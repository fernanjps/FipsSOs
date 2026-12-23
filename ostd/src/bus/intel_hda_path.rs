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

fn rank(pin: Widget) -> (u8, u8) {
    let kind = (pin.cfg_def >> 20) & 15;
    let score = match kind { 1 => 5, 2 => 4, 0 => 3, _ => 2 };
    (if pin.cfg_def >> 30 == 1 { 1 } else { score }, 15 - (pin.cfg_def as u8 & 15))
}

fn amp(node: Widget, afg: u8, input: Option<u8>, verb: &mut impl FnMut(u8, u32) -> Option<u32>) {
    let (flag, param, cmd) = match input {
        Some(idx) => (2, 0xf000d, 0x37000 | (u32::from(idx) << 8)),
        None => (4, 0xf0012, 0x3b000),
    };
    if node.wcaps & flag == 0 { return; }
    let source = if node.wcaps & 8 == 0 { afg } else { node.nid };
    if let Some(caps) = verb(source, param) {
        let gain = (caps & 127).min((caps >> 8) & 127);
        verb(node.nid, cmd | gain);
    }
}

/// Work outward from analog DACs. Every accepted edge points to an already
/// reachable node, so even cyclic mux lists terminate without recursive verbs.
pub fn route(nodes: &[Widget], afg: u8, format: u16, mut verb: impl FnMut(u8, u32) -> Option<u32>)
    -> Option<(u8, u8)>
{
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
            if next[i].is_some() || !matches!(w.wtype, 2..=4) { continue; }
            if let Some(index) = w.inputs.iter().position(|&n| n == nodes[src].nid) {
                next[i] = Some((src, index as u8));
                if w.wtype != 4 {
                    queue[tail] = i;
                    tail += 1;
                }
            }
        }
    }
    let mut cur = nodes.iter().enumerate()
        .filter(|(i, w)| w.wtype == 4 && w.cfg_def >> 30 != 1 && w.pcaps & 16 != 0 && next[*i].is_some())
        .max_by_key(|(_, w)| (rank(**w), u8::MAX - w.nid))?.0;
    let pin = nodes[cur];
    loop {
        let w = nodes[cur];
        verb(w.nid, 0x70500)?;
        if let Some((src, idx)) = next[cur] {
            // Mixers have independently gated inputs, never a connection select.
            if w.wtype != 2 { verb(w.nid, 0x70100 | u32::from(idx))?; }
            amp(w, afg, Some(idx), &mut verb);
            amp(w, afg, None, &mut verb);
            cur = src;
        } else {
            verb(w.nid, 0x70610)?;
            verb(w.nid, 0x20000 | u32::from(format))?;
            amp(w, afg, None, &mut verb);
            break;
        }
    }
    let hp = (pin.cfg_def >> 20) & 15 == 2 && pin.pcaps & 8 != 0;
    verb(pin.nid, if hp { 0x707c0 } else { 0x70740 })?;
    for w in nodes {
        if w.wtype == 4 && w.pcaps & 0x10010 == 0x10010 &&
            (w.nid == pin.nid || (w.cfg_def >> 30 != 1 && (w.cfg_def >> 20) & 15 <= 2)) {
            if w.nid != pin.nid { verb(w.nid, 0x70500); }
            verb(w.nid, 0x70c02);
        }
    }
    Some((nodes[cur].nid, pin.nid))
}
