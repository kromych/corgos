//! Conservative analog microphone routing and completed input periods.
//! No monitor mixes, line inputs, digital pins or speaker loopback.
use crate::hda::{HdaWidgetInfo, WTYPE_AUDIO_IN, WTYPE_PIN, WTYPE_SELECTOR};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MicrophonePath {
    pub adc: u8,
    pub adc_index: u8,
    pub selector: Option<(u8, u8)>,
    pub pin: u8,
    pub pin_control: u8,
    pub gain: Option<u8>,
}

fn microphone(w: &HdaWidgetInfo) -> bool {
    w.wtype == WTYPE_PIN
        && w.pin_default_device() == 10
        && w.pin_connectivity() != 1
        && w.pin_caps & (1 << 5) != 0
        && !w.is_digital()
}

/// One direct input pin or a single selector between the pin and ADC.
/// Reject mixed routes since selecting one input cannot silence the others.
pub fn find_microphone(widgets: &[HdaWidgetInfo]) -> Option<MicrophonePath> {
    let lookup = |nid| widgets.iter().find(|w| w.nid == nid);
    let mut internal = None;
    for adc in widgets
        .iter()
        .filter(|w| w.wtype == WTYPE_AUDIO_IN && !w.is_digital() && w.wcap & 1 != 0)
    {
        for (i, &node) in adc.conn_list.iter().take(16).enumerate() {
            let Some(first) = lookup(node) else { continue };
            let selector = first.wtype == WTYPE_SELECTOR && !first.is_digital();
            let pins = if selector {
                first.conn_list.as_slice()
            } else {
                core::slice::from_ref(&node)
            };
            for (j, &id) in pins.iter().take(16).enumerate() {
                let Some(pin) = lookup(id).filter(|p| microphone(p)) else {
                    continue;
                };
                // Use only an advertised bias setting and no gain above 0 dB.
                let bias = if pin.pin_caps & (1 << 12) != 0 {
                    4
                } else if pin.pin_caps & (1 << 9) != 0 {
                    1
                } else {
                    0
                };
                let gain = (adc.in_amp_cap & 0x7f).min((adc.in_amp_cap >> 8) & 0x7f) as u8;
                let route = MicrophonePath {
                    adc: adc.nid,
                    adc_index: i as u8,
                    selector: selector.then_some((node, j as u8)),
                    pin: id,
                    pin_control: 0x20 | bias,
                    gain: adc.has_in_amp().then_some(gain),
                };
                if pin.pin_connectivity() == 0 {
                    return Some(route);
                }
                internal.get_or_insert(route);
            }
        }
    }
    internal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hda::{WTYPE_AUDIO_OUT, WTYPE_MIXER};
    use alloc::vec;

    fn widget(nid: u8, wtype: u8, connections: &[u8]) -> HdaWidgetInfo {
        HdaWidgetInfo {
            nid,
            wtype,
            wcap: 1,
            pin_caps: 1 << 5,
            config_default: 10 << 20,
            out_amp_cap: 0,
            in_amp_cap: 0,
            conn_list: connections.to_vec(),
        }
    }

    #[test]
    fn only_analog_microphone_routes_are_eligible() {
        let mut widgets = vec![widget(2, WTYPE_AUDIO_IN, &[3]), widget(3, WTYPE_PIN, &[])];
        assert_eq!(find_microphone(&widgets).unwrap().pin, 3);
        widgets[1].config_default = 8 << 20;
        assert_eq!(find_microphone(&widgets), None);
        widgets[1].config_default = (10 << 20) | (1 << 30);
        assert_eq!(find_microphone(&widgets), None);
        widgets[1].config_default = 10 << 20;
        widgets[1].wcap |= 1 << 9;
        assert_eq!(find_microphone(&widgets), None);
        widgets[1].wcap = 1;
        widgets[0].wtype = WTYPE_AUDIO_OUT;
        assert_eq!(find_microphone(&widgets), None);
    }

    #[test]
    fn a_selector_can_choose_the_external_input_but_a_mixer_cannot() {
        let mut widgets = vec![
            widget(2, WTYPE_AUDIO_IN, &[3]),
            widget(3, WTYPE_SELECTOR, &[4, 5]),
            widget(4, WTYPE_PIN, &[]),
            widget(5, WTYPE_PIN, &[]),
        ];
        widgets[2].config_default |= 2 << 30;
        widgets[3].pin_caps |= 1 << 12;
        let p = find_microphone(&widgets).unwrap();
        assert_eq!((p.pin, p.selector, p.pin_control), (5, Some((3, 1)), 0x24));
        widgets[1].wtype = WTYPE_MIXER;
        assert_eq!(find_microphone(&widgets), None);
        widgets[1].wtype = WTYPE_SELECTOR;
        widgets[1].conn_list = vec![3];
        assert_eq!(find_microphone(&widgets), None);
    }
}
