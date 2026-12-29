//! Codec discovery, path selection and widget programming.

use super::{path, FMT_48KHZ_16BIT_2CH};
use path::{RouteResult, Widget as WidgetMeta};

#[derive(Clone, Copy, Default)]
pub(super) struct CodecConfig {
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub adc_nid: u8,
    pub pin_in_nid: u8,
    pub dac_gain: u8,
    pub pin_gain: u8,
    pub vol_knob_nid: u8,
    pub eapd_enabled: bool,
}

fn find_widget(widgets: &[WidgetMeta], nid: u8) -> Option<WidgetMeta> {
    widgets.iter().copied().find(|w| w.nid == nid)
}

pub(super) fn configure_codec_io(mut verb: impl FnMut(u8, u32) -> Option<u32>) -> CodecConfig {
    let sub = verb(0, 0xF0004).unwrap_or(0);
    let fg_start = ((sub >> 16) & 0xFF) as u8;
    let fg_count = (sub & 0xFF) as u8;

    let mut afg_nid = 0u8;
    for nid in (fg_start..=u8::MAX).take(fg_count as usize).filter(|&n| n != 0) {
        let fg_type = verb(nid, 0xF0005).unwrap_or(0) & 0xFF;
        if fg_type == 0x01 {
            afg_nid = nid;
            break;
        }
    }
    if afg_nid == 0 {
        return CodecConfig::default();
    }
    let _ = verb(afg_nid, 0x70500); // D0 power
    let wsub = verb(afg_nid, 0xF0004).unwrap_or(0);
    let w_start = ((wsub >> 16) & 0xFF) as u8;
    let w_count = (wsub & 0xFF) as u8;

    let mut widgets = [WidgetMeta::default(); path::LIMIT];
    let mut w_len = 0usize;
    let (mut fallback_dac, mut fallback_adc) = (0u8, 0u8);
    let mut output_pins = [false; 256];

    for nid in (w_start..=u8::MAX).take(usize::from(w_count).min(widgets.len())) {
        if nid == 0 || nid == afg_nid { continue; }
        let Some(wcaps) = verb(nid, 0xF0009) else { continue; };
        let wtype = ((wcaps >> 20) & 0xF) as u8;
        let (mut pcaps, mut cfg_def) = (0u32, 0u32);
        if wtype == 0x0 && wcaps & (1 << 9) == 0 && fallback_dac == 0 {
            fallback_dac = nid;
        } else if wtype == 0x1 && wcaps & (1 << 9) == 0 && fallback_adc == 0 {
            fallback_adc = nid;
        } else if wtype == 0x4 {
            pcaps = verb(nid, 0xF000C).unwrap_or(0);
            cfg_def = verb(nid, 0xF1C00).unwrap_or(0);
        }
        if w_len < widgets.len() {
            let mut inputs = [0; 16];
            if matches!(wtype, 1..=4) && wcaps & (1 << 8) != 0 {
                if let Some(raw) = verb(nid, 0xF000E) {
                    inputs = path::connections(raw, |i| verb(nid, 0xF0200 | i))
                        .unwrap_or_default();
                }
            }
            widgets[w_len] = WidgetMeta { nid, wtype, wcaps, pcaps, cfg_def, inputs };
            w_len += 1;
        }
    }

    let active_widgets = &widgets[..w_len];
    let route = path::route_detailed(active_widgets, afg_nid, FMT_48KHZ_16BIT_2CH,
        |nid, cmd| {
            let response = verb(nid, cmd)?;
            if matches!(cmd, 0x70740 | 0x707c0) { output_pins[nid as usize] = true; }
            Some(response)
        }).unwrap_or_else(|| {
        // Older codecs may lack a discoverable pin connection list.
        if active_widgets.iter().any(|w| w.wtype == 4 && w.pcaps & 16 != 0 && w.wcaps & 256 != 0) {
            return RouteResult::default();
        }
        let mut dac_gain = 0u8;
        if fallback_dac != 0 {
            let _ = verb(fallback_dac, 0x70500);
            let _ = verb(fallback_dac, 0x70610);
            let _ = verb(fallback_dac, 0x20000 | u32::from(FMT_48KHZ_16BIT_2CH));
            if let Some(w) = find_widget(active_widgets, fallback_dac) {
                dac_gain = path::amp(w, afg_nid, None,
                    &mut verb).unwrap_or(0);
            }
        }
        RouteResult { dac_nid: fallback_dac, dac_gain, ..RouteResult::default() }
    });
    // Never retask an actual output jack as an input, even on single-DAC codecs.
    let best_in_pin = active_widgets.iter()
        .filter(|w| w.wtype == 4 && w.pcaps & 0x20 != 0 && w.wcaps & 0x200 == 0
            && w.cfg_def >> 30 != 1 && !output_pins[w.nid as usize])
        .max_by_key(|w| match (w.cfg_def >> 20) & 15 { 10 => 4, 8 => 3, _ => 2 })
        .map_or(0, |w| w.nid);

    // Carry the hardware connection index to both selector and input amp.
    let adc = active_widgets.iter()
        .filter(|w| w.wtype == 1 && w.wcaps & 0x200 == 0 && best_in_pin != 0)
        .find_map(|w| w.inputs.iter().position(|&c| c == best_in_pin)
            .map(|index| (w.nid, index as u8)));
    let (adc_nid, adc_index) = adc.unwrap_or((fallback_adc, 0));
    if adc_nid != 0 {
        let _ = verb(adc_nid, 0x70500); // D0
        if adc.is_some() {
            let _ = verb(adc_nid, 0x70100 | u32::from(adc_index));
        }
        let _ = verb(adc_nid, 0x70620); // Stream 2, Ch 0
        let _ = verb(adc_nid, 0x20000 | (FMT_48KHZ_16BIT_2CH as u32));
        if let Some(w) = find_widget(active_widgets, adc_nid) {
            let _ = path::amp(w, afg_nid, Some(adc_index), &mut verb);
        }
    }
    if best_in_pin != 0 {
        let _ = verb(best_in_pin, 0x70500); // D0
        let _ = verb(best_in_pin, 0x70720); // Pin IN_EN
        if let Some(w) = find_widget(active_widgets, best_in_pin) {
            let _ = path::amp(w, afg_nid, Some(0), &mut verb);
        }
    }

    CodecConfig {
        dac_nid: route.dac_nid,
        pin_nid: route.pin_nid,
        adc_nid,
        pin_in_nid: best_in_pin,
        dac_gain: route.dac_gain,
        pin_gain: route.pin_gain,
        vol_knob_nid: route.vol_knob_nid,
        eapd_enabled: route.eapd_enabled,
    }
}
