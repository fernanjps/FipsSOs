//! Bounded analog playback routing. Keep the hardware connection index on each edge.
#[derive(Clone, Copy, Default)]
pub struct Widget {
    pub nid: u8,
    pub wtype: u8,
    pub wcaps: u32,
    pub pcaps: u32,
    pub cfg_def: u32,
    pub inputs: [u8; 16],
}

pub const LIMIT: usize = 128;

/// Decode all or none. Silently skipping a zero or truncating a range
/// would program a different selector/amp index from the one in the codec.
pub fn connections(raw: u32, mut read: impl FnMut(u32) -> Option<u32>) -> Option<[u8; 16]> {
    let len = raw & 0x7f;
    if raw > 0xff || len > 16 { return None; }
    let width = if raw & 0x80 != 0 { 16 } else { 8 };
    let range = 1u32 << (width - 1);
    let mut out = [0u8; 16];
    let mut count = 0;
    let mut word = 0;
    for i in 0..len {
        if i % (32 / width) == 0 { word = read(i)?; }
        let target = u8::try_from(word & (range - 1)).ok()?;
        if target == 0 { return None; }
        let start = if word & range != 0 {
            if count == 0 || target <= out[count - 1] { return None; }
            out[count - 1] + 1
        } else { target };
        for n in start..=target {
            *out.get_mut(count)? = n;
            count += 1;
        }
        word >>= width;
    }
    Some(out)
}

/// Intel HDA 7.3.4.10. Offset is the 0 dB step even when zero. Bit 31
/// controls mute support independently of gain. Never request positive gain.
#[inline]
pub const fn amp_gain_0db(caps: u32, _is_output: bool) -> u32 {
    let offset = caps & 0x7f;
    let steps = (caps >> 8) & 0x7f;
    if offset > steps { steps } else { offset }
}

/// Summary of the configured analog playback path and amplifier programming.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteResult {
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub dac_gain: u8,
    pub pin_gain: u8,
    pub vol_knob_nid: u8,
    pub eapd_enabled: bool,
    pub aux_dac_nid: u8,
}

fn rank(pin: Widget) -> (u8, u8) {
    let kind = (pin.cfg_def >> 20) & 15;
    let score = match kind { 1 => 5, 2 => 4, 0 => 3, _ => 2 };
    (if pin.cfg_def >> 30 == 1 { 1 } else { score }, 15 - (pin.cfg_def as u8 & 15))
}

pub(crate) fn amp(
    node: Widget,
    afg: u8,
    input: Option<u8>,
    verb: &mut impl FnMut(u8, u32) -> Option<u32>,
) -> Option<u8> {
    let is_output = input.is_none();
    let (flag, param, cmd) = match input {
        Some(idx) => (2, 0xf000d, 0x37000 | (u32::from(idx) << 8)),
        None => (4, 0xf0012, 0x3b000),
    };
    if node.wcaps & flag == 0 {
        return None;
    }
    let source = if node.wcaps & 8 == 0 { afg } else { node.nid };
    let mut caps = verb(source, param)?;
    if caps == 0 && source != afg {
        if let Some(afg_caps) = verb(afg, param) {
            caps = afg_caps;
        }
    }
    // A fixed-gain widget without mute has no writable control.
    if caps & 0x8000_7f00 == 0 { return None; }
    let gain = amp_gain_0db(caps, is_output);
    verb(node.nid, cmd | gain)?;
    Some(gain as u8)
}

fn program_pin_path(
    nodes: &[Widget],
    next: &[Option<(usize, u8)>; LIMIT],
    pin_idx: usize,
    afg: u8,
    format: u16,
    used: &mut [bool; LIMIT],
    verb: &mut impl FnMut(u8, u32) -> Option<u32>,
) -> Option<(u8, u8, u8)> {
    let mut cur = pin_idx;
    let pin = nodes[pin_idx];
    let mut dac_gain = 0u8;
    let mut pin_gain = 0u8;
    loop {
        // A second jack can share a previously selected mux or converter.
        // Stop at the join. Never reprogram its stream, channel or format.
        if used[cur] {
            verb(pin.nid, if pin.pcaps & 8 != 0 { 0x707c0 } else { 0x70740 })?;
            return Some((0, 0, pin_gain));
        }
        used[cur] = true;
        let w = nodes[cur];
        verb(w.nid, 0x70500)?;
        if let Some((src, idx)) = next[cur] {
            // Mixers have independently gated inputs, never a connection select.
            if w.wtype != 2 { verb(w.nid, 0x70100 | u32::from(idx))?; }
            let _ = amp(w, afg, Some(idx), verb);
            if let Some(g) = amp(w, afg, None, verb) {
                if w.nid == pin.nid {
                    pin_gain = g;
                }
            }
            cur = src;
        } else {
            verb(w.nid, 0x70610)?;
            verb(w.nid, 0x20000 | u32::from(format))?;
            if let Some(g) = amp(w, afg, None, verb) {
                dac_gain = g;
            }
            break;
        }
    }
    let hp_enable = (pin.pcaps & 8) != 0;
    verb(pin.nid, if hp_enable { 0x707c0 } else { 0x70740 })?;
    Some((nodes[cur].nid, dac_gain, pin_gain))
}

fn configure_knob(w: Widget, verb: &mut impl FnMut(u8, u32) -> Option<u32>) -> Option<u8> {
    if w.wcaps & (1 << 10) != 0 { verb(w.nid, 0x70500)?; }
    let caps = verb(w.nid, 0xf0013)?;
    let steps = caps & 0x7f;
    // Delta advertises a writable value, not support for Direct. Verify
    // Direct and the value independently via Get Volume Knob Control.
    if caps & 0x80 == 0 || steps == 0 || caps > 0xff { return None; }
    let target = 0x80 | steps;
    verb(w.nid, 0x70f00 | target)?;
    (verb(w.nid, 0xf0f00)? & 0xff == target).then_some(w.nid)
}

/// Work outward from analog DACs. Every accepted edge points to an already
/// reachable node, so even cyclic mux lists terminate without recursive verbs.
pub fn route_detailed(
    nodes: &[Widget],
    afg: u8,
    format: u16,
    mut verb: impl FnMut(u8, u32) -> Option<u32>,
) -> Option<RouteResult> {
    let mut next = [None; LIMIT];
    let mut queue = [0usize; LIMIT];
    let mut tail = 0;
    if nodes.len() > LIMIT { return None; }
    let mut seen = [false; 256];
    for (i, w) in nodes.iter().enumerate() {
        if w.nid == 0 || core::mem::replace(&mut seen[usize::from(w.nid)], true) { return None; }
        if w.wtype == 0 && w.wcaps & (1 << 9) == 0 {
            queue[tail] = i;
            tail += 1;
        }
    }
    let mut head = 0;
    while head < tail {
        let src = queue[head];
        head += 1;
        for (i, w) in nodes.iter().enumerate() {
            if next[i].is_some() || w.wcaps & (1 << 9) != 0 || !matches!(w.wtype, 2..=4) { continue; }
            if let Some(index) = w.inputs.iter().position(|&n| n == nodes[src].nid) {
                next[i] = Some((src, index as u8));
                if w.wtype != 4 {
                    queue[tail] = i;
                    tail += 1;
                }
            }
        }
    }
    let primary_idx = nodes.iter().enumerate()
        .filter(|(i, w)| w.wtype == 4 && w.cfg_def >> 30 != 1 && w.pcaps & 16 != 0 && next[*i].is_some())
        .max_by_key(|(_, w)| (rank(**w), u8::MAX - w.nid))?.0;
    let pin = nodes[primary_idx];
    let mut used = [false; LIMIT];
    let (dac_nid, dac_gain, pin_gain) =
        program_pin_path(nodes, &next, primary_idx, afg, format, &mut used, &mut verb)?;

    // Broadcast stream 1 to disjoint secondary analog output DACs (e.g., STAC9221 Front/HP DAC0
    // alongside Speaker/LineOut DAC1) per Intel HDA Spec 7.3.3.11 without disturbing primary selectors.
    let mut aux_dac_nid = 0u8;
    for (i, w) in nodes.iter().enumerate() {
        let dev_type = (w.cfg_def >> 20) & 15;
        if w.wtype == 4
            && w.cfg_def >> 30 != 1
            && dev_type <= 2
            && (w.pcaps & 16) != 0
            && next[i].is_some()
            && !used[i]
        {
            let (aux_dac, _, _) =
                program_pin_path(nodes, &next, i, afg, format, &mut used, &mut verb)?;
            if aux_dac_nid == 0 { aux_dac_nid = aux_dac; }
        }
    }

    let mut vol_knob_nid = 0;
    let mut eapd_enabled = false;
    for (i, &w) in nodes.iter().enumerate() {
        if w.wtype == 6 {
            if let Some(nid) = configure_knob(w, &mut verb) {
                if vol_knob_nid == 0 { vol_knob_nid = nid; }
            }
        } else if used[i] && w.wtype == 4 && w.pcaps & 0x10000 != 0 {
            eapd_enabled |= verb(w.nid, 0x70c02).is_some();
        }
    }
    Some(RouteResult {
        dac_nid,
        pin_nid: pin.nid,
        dac_gain,
        pin_gain,
        vol_knob_nid,
        eapd_enabled,
        aux_dac_nid,
    })
}

/// Backward-compatible wrapper returning `(dac_nid, pin_nid)`.
#[cfg(test)]
pub fn route(nodes: &[Widget], afg: u8, format: u16, verb: impl FnMut(u8, u32) -> Option<u32>)
    -> Option<(u8, u8)>
{
    route_detailed(nodes, afg, format, verb).map(|r| (r.dac_nid, r.pin_nid))
}
