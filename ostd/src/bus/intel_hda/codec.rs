//! Codec discovery, path selection and widget programming.

use super::{path, send_verb, HdaController, FMT_48KHZ_16BIT_2CH};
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

unsafe fn unmute_input_amp(
    ctl: &mut HdaController,
    codec: u8,
    afg: u8,
    widget: WidgetMeta,
    idx: u8,
) {
    if widget.wcaps & (1 << 1) != 0 {
        let src = if widget.wcaps & 8 == 0 { afg } else { widget.nid };
        let mut caps = send_verb(ctl, codec, src, 0xF000D).unwrap_or(0);
        if caps == 0 && src != afg {
            caps = send_verb(ctl, codec, afg, 0xF000D).unwrap_or(0);
        }
        let gain = path::amp_gain_0db(caps, false);
        let _ = send_verb(
            ctl,
            codec,
            widget.nid,
            0x37000 | ((u32::from(idx) & 0x0F) << 8) | gain,
        );
    }
}

unsafe fn unmute_fallback_output_amp(
    ctl: &mut HdaController,
    codec: u8,
    afg: u8,
    widget: WidgetMeta,
) -> u8 {
    if widget.wcaps & (1 << 2) == 0 {
        return 0;
    }
    let src = if widget.wcaps & 8 == 0 { afg } else { widget.nid };
    let mut caps = send_verb(ctl, codec, src, 0xF0012).unwrap_or(0);
    if caps == 0 && src != afg {
        caps = send_verb(ctl, codec, afg, 0xF0012).unwrap_or(0);
    }
    let gain = path::amp_gain_0db(caps, true);
    let _ = send_verb(ctl, codec, widget.nid, 0x3B000 | gain);
    gain as u8
}

pub(super) unsafe fn configure_codec_io(ctl: &mut HdaController, codec: u8) -> CodecConfig {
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
        return CodecConfig::default();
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
    let route = path::route_detailed(active_widgets, afg_nid, FMT_48KHZ_16BIT_2CH,
        |nid, cmd| send_verb(ctl, codec, nid, cmd)).unwrap_or_else(|| {
        // Older codecs may lack a discoverable pin connection list.
        if active_widgets.iter().any(|w| w.wtype == 4 && w.pcaps & 16 != 0 && w.wcaps & 256 != 0) {
            return RouteResult::default();
        }
        let mut dac_gain = 0u8;
        if fallback_dac != 0 {
            let _ = send_verb(ctl, codec, fallback_dac, 0x70500);
            let _ = send_verb(ctl, codec, fallback_dac, 0x70610);
            let _ = send_verb(ctl, codec, fallback_dac, 0x20000 | u32::from(FMT_48KHZ_16BIT_2CH));
            if let Some(w) = find_widget(active_widgets, fallback_dac) {
                dac_gain = unmute_fallback_output_amp(ctl, codec, afg_nid, w);
            }
        }
        RouteResult { dac_nid: fallback_dac, dac_gain, ..RouteResult::default() }
    });
    // A bidirectional jack chosen for output (primary or broadcast) must never be switched back to IN_EN.
    if best_in_pin == route.pin_nid
        || (route.aux_dac_nid != 0
            && find_widget(active_widgets, best_in_pin)
                .is_some_and(|w| w.cfg_def >> 30 != 1 && ((w.cfg_def >> 20) & 15) <= 2))
    {
        best_in_pin = 0;
    }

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
            unmute_input_amp(ctl, codec, afg_nid, w, 0);
        }
    }
    if best_in_pin != 0 {
        let _ = send_verb(ctl, codec, best_in_pin, 0x70500); // D0
        let _ = send_verb(ctl, codec, best_in_pin, 0x70720); // Pin IN_EN
        if let Some(w) = find_widget(active_widgets, best_in_pin) {
            unmute_input_amp(ctl, codec, afg_nid, w, 0);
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
