//! Codec discovery, path selection and widget programming.

use super::{path, send_verb, HdaController, FMT_48KHZ_16BIT_2CH};
use path::Widget as WidgetMeta;

fn find_widget(widgets: &[WidgetMeta], nid: u8) -> Option<WidgetMeta> {
    widgets.iter().copied().find(|w| w.nid == nid)
}

unsafe fn unmute_input_amp(ctl: &mut HdaController, codec: u8, widget: WidgetMeta, idx: u8) {
    if widget.wcaps & (1 << 1) != 0 {
        let _ = send_verb(ctl, codec, widget.nid, 0x37000 | ((u32::from(idx) & 0x0F) << 8));
    }
}

pub(super) unsafe fn configure_codec_io(ctl: &mut HdaController, codec: u8) -> (u8, u8, u8, u8) {
    let sub = send_verb(ctl, codec, 0, 0xF0004).unwrap_or(0);
    let fg_start = ((sub >> 16) & 0xFF) as u8;
    let fg_count = (sub & 0xFF) as u8;

    let mut afg_nid = 0u8;
    for nid in (fg_start..=u8::MAX).take(fg_count as usize).filter(|&n| n != 0) {
        let fg_type = send_verb(ctl, codec, nid, 0xF0005).unwrap_or(0) & 0xFF;
        if fg_type == 0x01 {
            afg_nid = nid;
            break;
        }
    }
    if afg_nid == 0 {
        return (0, 0, 0, 0);
    }
    let _ = send_verb(ctl, codec, afg_nid, 0x70500); // D0 power
    let wsub = send_verb(ctl, codec, afg_nid, 0xF0004).unwrap_or(0);
    let w_start = ((wsub >> 16) & 0xFF) as u8;
    let w_count = (wsub & 0xFF) as u8;

    let mut widgets = [WidgetMeta::default(); path::LIMIT];
    let mut w_len = 0usize;
    let (mut fallback_dac, mut fallback_adc) = (0u8, 0u8);
    let (mut best_in_pin, mut best_in_score) = (0u8, 0u8);

    for nid in (w_start..=u8::MAX).take(usize::from(w_count).min(widgets.len())) {
        if nid == 0 || nid == afg_nid { continue; }
        let Some(wcaps) = send_verb(ctl, codec, nid, 0xF0009) else { continue; };
        let wtype = ((wcaps >> 20) & 0xF) as u8;
        let (mut pcaps, mut cfg_def) = (0u32, 0u32);
        if wtype == 0x0 && wcaps & (1 << 9) == 0 && fallback_dac == 0 {
            fallback_dac = nid;
        } else if wtype == 0x1 && fallback_adc == 0 {
            fallback_adc = nid;
        } else if wtype == 0x4 {
            pcaps = send_verb(ctl, codec, nid, 0xF000C).unwrap_or(0);
            cfg_def = send_verb(ctl, codec, nid, 0xF1C00).unwrap_or(0);
            let conn = (cfg_def >> 30) & 0x3;
            let dev_type = (cfg_def >> 20) & 0xF;
            if (pcaps & 0x20) != 0 {
                let score = if conn == 1 {
                    1
                } else {
                    match dev_type {
                        0xA => 4, // Mic In
                        0x8 => 3, // Line In
                        _ => 2,
                    }
                };
                if score > best_in_score {
                    best_in_score = score;
                    best_in_pin = nid;
                }
            }
        }
        if w_len < widgets.len() {
            let mut inputs = [0; 16];
            if matches!(wtype, 1..=4) && wcaps & (1 << 8) != 0 {
                if let Some(raw) = send_verb(ctl, codec, nid, 0xF000E) {
                    inputs = path::connections(raw, |i| send_verb(ctl, codec, nid, 0xF0200 | i))
                        .unwrap_or_default();
                }
            }
            widgets[w_len] = WidgetMeta { nid, wtype, wcaps, pcaps, cfg_def, inputs };
            w_len += 1;
        }
    }

    let active_widgets = &widgets[..w_len];
    let (dac_nid, best_out_pin) = path::route(active_widgets, afg_nid, FMT_48KHZ_16BIT_2CH,
        |nid, cmd| send_verb(ctl, codec, nid, cmd)).unwrap_or_else(|| {
        // Older codecs may lack a discoverable pin connection list.
        if active_widgets.iter().any(|w| w.wtype == 4 && w.pcaps & 16 != 0 && w.wcaps & 256 != 0) {
            return (0, 0);
        }
        if fallback_dac != 0 {
            let _ = send_verb(ctl, codec, fallback_dac, 0x70500);
            let _ = send_verb(ctl, codec, fallback_dac, 0x70610);
            let _ = send_verb(ctl, codec, fallback_dac, 0x20000 | u32::from(FMT_48KHZ_16BIT_2CH));
        }
        (fallback_dac, 0)
    });
    // A bidirectional jack chosen for output must never be switched back to IN_EN.
    if best_in_pin == best_out_pin { best_in_pin = 0; }

    // Input path: ADC -> Pin In
    let mut adc_nid = fallback_adc;
    if best_in_pin != 0 {
        for w in active_widgets {
            if w.wtype == 0x1 {
                if let Some(pos) = w.inputs.iter().position(|&c| c == best_in_pin) {
                    adc_nid = w.nid;
                    let _ = send_verb(ctl, codec, adc_nid, 0x70100 | (pos as u32));
                    break;
                }
            }
        }
    }
    if adc_nid != 0 {
        let _ = send_verb(ctl, codec, adc_nid, 0x70500); // D0
        let _ = send_verb(ctl, codec, adc_nid, 0x70620); // Stream 2, Ch 0
        let _ = send_verb(ctl, codec, adc_nid, 0x20000 | (FMT_48KHZ_16BIT_2CH as u32));
        if let Some(w) = find_widget(active_widgets, adc_nid) {
            unmute_input_amp(ctl, codec, w, 0);
        }
    }
    if best_in_pin != 0 {
        let _ = send_verb(ctl, codec, best_in_pin, 0x70500); // D0
        let _ = send_verb(ctl, codec, best_in_pin, 0x70720); // Pin IN_EN
        if let Some(w) = find_widget(active_widgets, best_in_pin) {
            unmute_input_amp(ctl, codec, w, 0);
        }
    }

    (dac_nid, best_out_pin, adc_nid, best_in_pin)
}
