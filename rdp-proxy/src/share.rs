//! What Windows says on the I/O channel beside the picture
//! (docs/BROWSER-RDP-PROXY.md, 2c): its Share Control PDUs (MS-RDPBCGR
//! 2.2.8.1.1.1.1). They pass as they came but for three things a page must
//! not be handed:
//!
//! - a desktop larger than any Keybash opens, for which the page would take
//!   the memory at once;
//! - the auto-reconnect cookie, with which Windows lets a client back into
//!   the session without a password: past Keybash, and unrecorded. Its secret
//!   is blanked;
//! - a redirection to another server, which can carry the account's password.
//!   It ends the session, as the page could not follow it; one that says it is
//!   only for information is left out.

use ironrdp_core::decode;
use ironrdp_pdu::rdp::capability_sets::CapabilitySet;
use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu};

use crate::policy::LARGEST_DESKTOP;
use crate::refusal::Refusal;

/// The Share Control Header: the PDU's length, its type and its source.
const HEADER: usize = 6;
// The types, in the low four bits (MS-RDPBCGR 2.2.8.1.1.1.1 and 2.2.13.3.1).
const DEMAND_ACTIVE: u16 = 0x1;
const DATA: u16 = 0x7;
const REDIRECTION: u16 = 0xA;

/// Where a Basic Security Header's `flagsHi` is zero, a Share Control Header
/// has the PDU's type, which never is.
const SEC_REDIRECTION_PKT: u16 = 0x0400;
const SEC_LICENSE_PKT: u16 = 0x0080;

// A Share Data PDU's own type and compression (2.2.8.1.1.1.2), after the
// header, the share ID, a pad, the stream and the length.
const DATA_TYPE: usize = 14;
const COMPRESSION: usize = 15;
const COMPRESSED: u8 = 0x20;
const SAVE_SESSION_INFO: u8 = 0x26;
const POINTER: u8 = 0x1B;
// A pointer's own kind (2.2.9.1.1.4), and those of a pointer with its shape.
const POINTER_KIND: usize = 18;
const SHAPES: [u16; 2] = [6, 8];
/// What VirtualBox says is the length of a pointer with its shape, however
/// long it is: the headers alone.
const POINTER_HEADERS: usize = 24;

// Save Session Info (2.2.10.1): the kind of information, and in the extended
// kind the length, the fields that follow, and the first of them, the
// cookie: its length twice, a version, the session and the secret.
const INFO_TYPE: usize = 18;
const EXTENDED: u32 = 3;
const FIELDS: usize = 24;
const RECONNECT_COOKIE: u32 = 0x01;
const COOKIE_LENGTHS: [usize; 2] = [28, 32];
const COOKIE_LENGTH: u32 = 28;
const COOKIE_SECRET: std::ops::Range<usize> = 44..60;

/// Checks one message from Windows. Returns what goes to the browser in its
/// place, possibly nothing, or `None` when it goes as it came.
pub fn from_windows(data: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
    desktop_size(data)?;
    let Some(kind) = word(data, 2) else {
        return Ok(None);
    };
    if kind == 0 {
        // A Basic Security Header: licensing, or a redirection in its older form.
        let flags = word(data, 0).unwrap_or_default();
        let redirects = flags & SEC_REDIRECTION_PKT != 0 && flags & SEC_LICENSE_PKT == 0;
        return if redirects { Err(Refusal::Redirection) } else { Ok(None) };
    }
    // Windows may put several PDUs in one message, one behind the other.
    let mut instead: Option<Vec<u8>> = None;
    let mut at = 0;
    while at < data.len() {
        let rest = &data[at..];
        let pdu = &rest[..length(rest)];
        let kept = match word(pdu, 2) {
            Some(kind) if kind & 0x0F == DATA => without_cookie(pdu)?,
            Some(kind) if kind & 0x0F == REDIRECTION && matches!(kind >> 4, 0 | 1) => {
                only_information(pdu)?;
                Some(Vec::new())
            }
            _ => None,
        };
        match (kept, &mut instead) {
            (Some(kept), Some(out)) => out.extend_from_slice(&kept),
            (Some(kept), None) => instead = Some([&data[..at], &kept].concat()),
            (None, Some(out)) => out.extend_from_slice(pdu),
            (None, None) => {}
        }
        at += pdu.len();
    }
    Ok(instead)
}

/// How much of `rest` its first PDU takes: what the PDU says, or all of it
/// when it says nothing that fits, as VirtualBox does of a pointer's shape,
/// which comes alone.
fn length(rest: &[u8]) -> usize {
    let said = usize::from(word(rest, 0).unwrap_or_default());
    let shape = said == POINTER_HEADERS
        && rest.get(DATA_TYPE) == Some(&POINTER)
        && word(rest, POINTER_KIND).is_some_and(|kind| SHAPES.contains(&kind));
    if said < HEADER || said > rest.len() || shape {
        return rest.len();
    }
    said
}

/// The desktop Windows says it opens is one a browser may ask for, give or
/// take what Windows rounds. The page's IronRDP reads this message whole, on
/// whichever channel it comes, so it is read here the same way; what does not
/// decode here does not there.
fn desktop_size(data: &[u8]) -> Result<(), Refusal> {
    if word(data, 2).is_none_or(|kind| kind & 0x0F != DEMAND_ACTIVE) {
        return Ok(());
    }
    let Ok(ShareControlHeader {
        share_control_pdu: ShareControlPdu::ServerDemandActive(said),
        ..
    }) = decode::<ShareControlHeader>(data)
    else {
        return Ok(());
    };
    for set in &said.pdu.capability_sets {
        if let CapabilitySet::Bitmap(bitmap) = set
            && (bitmap.desktop_width > LARGEST_DESKTOP.0 || bitmap.desktop_height > LARGEST_DESKTOP.1)
        {
            return Err(Refusal::DesktopSize);
        }
    }
    Ok(())
}

/// A Save Session Info with an auto-reconnect cookie, its secret blanked;
/// `None` for any other Share Data PDU. One that cannot be read here ends the
/// session: compressed, though the page asks for no compression, or cut.
fn without_cookie(pdu: &[u8]) -> Result<Option<Vec<u8>>, Refusal> {
    if pdu.get(DATA_TYPE) != Some(&SAVE_SESSION_INFO) {
        return Ok(None);
    }
    let long = |at| long(pdu, at).ok_or(Refusal::LogonInformation);
    if pdu.get(COMPRESSION).is_none_or(|flags| flags & COMPRESSED != 0) {
        return Err(Refusal::LogonInformation);
    }
    if long(INFO_TYPE)? != EXTENDED || long(FIELDS)? & RECONNECT_COOKIE == 0 {
        return Ok(None);
    }
    for at in COOKIE_LENGTHS {
        if long(at)? != COOKIE_LENGTH {
            return Err(Refusal::LogonInformation);
        }
    }
    let mut blanked = pdu.to_vec();
    blanked.get_mut(COOKIE_SECRET).ok_or(Refusal::LogonInformation)?.fill(0);
    Ok(Some(blanked))
}

/// Refuses a redirection, unless it says that it is only for information.
fn only_information(pdu: &[u8]) -> Result<(), Refusal> {
    match decode::<ShareControlHeader>(pdu).map(|header| header.share_control_pdu) {
        Ok(ShareControlPdu::ServerRedirect(said)) if said.is_informational() => Ok(()),
        _ => Err(Refusal::Redirection),
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let b = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn long(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::rdp::capability_sets::{Bitmap, BitmapDrawingFlags, DemandActive, ServerDemandActive};
    use ironrdp_pdu::rdp::client_info::CompressionType;
    use ironrdp_pdu::rdp::headers::{
        CompressionFlags, ServerDeactivateAll, ShareDataHeader, ShareDataPdu, StreamPriority,
    };
    use ironrdp_pdu::rdp::server_redirection::{ServerRedirectionFlags, ServerRedirectionPdu};
    use ironrdp_pdu::rdp::session_info::{
        InfoData, InfoType, LogonErrorNotificationData, LogonErrorNotificationType, LogonErrorsInfo, LogonExFlags,
        LogonInfo, LogonInfoExtended, LogonInfoVersion2, SaveSessionInfoPdu, ServerAutoReconnect,
    };

    /// The secret Windows would put in its cookie.
    pub(crate) const SECRET: [u8; 16] = *b"a-secret-of-16-b";

    fn share(pdu: ShareControlPdu) -> Vec<u8> {
        encode_vec(&ShareControlHeader {
            share_control_pdu: pdu,
            pdu_source: 1002,
            share_id: 66538,
        })
        .expect("share control")
    }

    fn share_data(pdu: ShareDataPdu) -> Vec<u8> {
        share(ShareControlPdu::Data(ShareDataHeader {
            share_data_pdu: pdu,
            stream_priority: StreamPriority::Low,
            compression_flags: CompressionFlags::empty(),
            compression_type: CompressionType::K8,
        }))
    }

    fn bitmap(width: u16, height: u16) -> CapabilitySet {
        CapabilitySet::Bitmap(Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: width,
            desktop_height: height,
            desktop_resize_flag: true,
            drawing_flags: BitmapDrawingFlags::empty(),
        })
    }

    /// Windows' Demand Active with these capability sets.
    fn demand_active_with(capability_sets: Vec<CapabilitySet>) -> Vec<u8> {
        share(ShareControlPdu::ServerDemandActive(ServerDemandActive {
            pdu: DemandActive {
                source_descriptor: "RDP".into(),
                capability_sets,
            },
        }))
    }

    pub(crate) fn demand_active(width: u16, height: u16) -> Vec<u8> {
        demand_active_with(vec![bitmap(width, height)])
    }

    /// Windows' Save Session Info after a logon, with the cookie, a logon
    /// error beside it, or neither.
    pub(crate) fn logon_info(cookie: bool, error: bool) -> Vec<u8> {
        let mut present_fields_flags = LogonExFlags::empty();
        present_fields_flags.set(LogonExFlags::AUTO_RECONNECT_COOKIE, cookie);
        present_fields_flags.set(LogonExFlags::LOGON_ERRORS, error);
        share_data(ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu {
            info_type: InfoType::LogonExtended,
            info_data: InfoData::LogonExtended(LogonInfoExtended {
                present_fields_flags,
                auto_reconnect: cookie.then_some(ServerAutoReconnect {
                    logon_id: 7,
                    random_bits: SECRET,
                }),
                errors_info: error.then_some(LogonErrorsInfo {
                    error_type: LogonErrorNotificationType::SessionContinue,
                    error_data: LogonErrorNotificationData::SessionId(7),
                }),
            }),
        }))
    }

    /// A broker's redirection: another server, with the account's password.
    pub(crate) fn redirection(information: bool) -> Vec<u8> {
        let mut flags = ServerRedirectionFlags::empty();
        flags.set(ServerRedirectionFlags::NO_REDIRECT, information);
        share(ShareControlPdu::ServerRedirect(Box::new(ServerRedirectionPdu {
            session_id: 7,
            flags,
            password: Some(b"p\0w\0\0\0".to_vec()),
            ..ServerRedirectionPdu::default()
        })))
    }

    fn holds(data: &[u8], what: &[u8]) -> bool {
        data.windows(what.len()).any(|w| w == what)
    }

    /// The desktop Windows says it opens: whatever Keybash opens passes, and
    /// what Windows rounds of it; anything larger ends the session, whichever
    /// of the capabilities says it.
    #[test]
    fn a_desktop_larger_than_any_keybash_opens_is_refused() {
        for (width, height) in [(200, 200), (1366, 768), (1600, 900), (1921, 1081), (3840, 2160), (0, 0)] {
            assert_eq!(
                from_windows(&demand_active(width, height)),
                Ok(None),
                "{width}x{height}"
            );
        }
        for (width, height) in [
            (3841, 2160),
            (3840, 2161),
            (2160, 3840),
            (16_000, 16_000),
            (u16::MAX, 1),
        ] {
            let refused = Err(Refusal::DesktopSize);
            assert_eq!(from_windows(&demand_active(width, height)), refused, "{width}x{height}");
            let second = demand_active_with(vec![bitmap(1600, 900), bitmap(width, height)]);
            assert_eq!(from_windows(&second), refused, "{width}x{height}, said second");
            // Its length says nothing to the browser, which reads it all.
            for length in [0u16, 6, 40, u16::MAX] {
                let mut other = demand_active(width, height);
                other[..2].copy_from_slice(&length.to_le_bytes());
                assert_eq!(from_windows(&other), refused, "{width}x{height}, {length} bytes said");
            }
        }
        // One that does not decode opens no desktop in the page either.
        let cut = &demand_active(16_000, 16_000)[..40];
        assert!(decode::<ShareControlHeader>(cut).is_err());
        assert_eq!(from_windows(cut), Ok(None));
    }

    /// The cookie's secret goes to nobody, and nothing else changes.
    #[test]
    fn the_reconnect_cookie_is_blanked() {
        for error in [false, true] {
            let sent = logon_info(true, error);
            assert!(holds(&sent, &SECRET), "the test sends a cookie");
            let got = from_windows(&sent).expect("passes").expect("written again");
            assert!(!holds(&got, &SECRET));
            let mut expected = sent.clone();
            expected[COOKIE_SECRET].fill(0);
            assert_eq!(got, expected, "only the secret changes");
            // The page still reads it, and what else it says.
            let Ok(ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu:
                    ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu {
                        info_data: InfoData::LogonExtended(info),
                        ..
                    }),
                ..
            })) = decode::<ShareControlHeader>(&got).map(|h| h.share_control_pdu)
            else {
                panic!("not a Save Session Info");
            };
            let cookie = info.auto_reconnect.expect("a blank cookie");
            assert_eq!((cookie.logon_id, cookie.random_bits), (7, [0; 16]));
            assert_eq!(info.errors_info.is_some(), error);
        }
        // Behind another PDU, before one, and in the middle. A pointer Windows
        // has sent before is as short as one of VirtualBox's says it is.
        let other = share(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll));
        let known = share_data(ShareDataPdu::Pointer(vec![7, 0, 0, 0, 3, 0]));
        assert_eq!(known.len(), POINTER_HEADERS);
        let mut blank = logon_info(true, false);
        blank[COOKIE_SECRET].fill(0);
        for (before, after) in [(&other[..], &[][..]), (&[], &other), (&other, &other), (&known, &known)] {
            let sent = [before, &logon_info(true, false), after].concat();
            assert_eq!(from_windows(&sent), Ok(Some([before, &blank, after].concat())));
        }
        // A length that cannot be one: the PDU is then the whole message.
        for said in (0..6).chain([u16::MAX]) {
            let mut sent = logon_info(true, false);
            sent[..2].copy_from_slice(&said.to_le_bytes());
            let got = from_windows(&sent).expect("passes").expect("written again");
            assert!(!holds(&got, &SECRET), "{said} bytes said");
        }
        let twice = [logon_info(true, false), logon_info(true, true)].concat();
        assert!(!holds(
            &from_windows(&twice).expect("passes").expect("written again"),
            &SECRET
        ));
    }

    /// Logon information without a cookie passes as it came; what might hide
    /// one ends the session.
    #[test]
    fn logon_information_is_read_or_refused() {
        // A plain notice is padding from its kind on, whatever stands in it.
        let mut notice = share_data(ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu {
            info_type: InfoType::PlainNotify,
            info_data: InfoData::PlainNotify,
        }));
        let quiet = notice.clone();
        notice[INFO_TYPE + 4..].fill(0xFF);
        for sent in [
            logon_info(false, true),
            logon_info(false, false),
            quiet,
            notice,
            share_data(ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu {
                info_type: InfoType::LogonLong,
                info_data: InfoData::LogonInfoV2(LogonInfoVersion2 {
                    logon_info: LogonInfo {
                        session_id: 7,
                        user_name: "kb-user".into(),
                        domain_name: "KB".into(),
                    },
                }),
            })),
        ] {
            assert_eq!(from_windows(&sent), Ok(None));
        }
        let refused = Err(Refusal::LogonInformation);
        let whole = logon_info(true, false);
        let mut compressed = whole.clone();
        compressed[COMPRESSION] |= COMPRESSED;
        assert_eq!(from_windows(&compressed), refused, "compressed");
        // A length that is not the cookie's: where its secret is, is not known.
        for at in COOKIE_LENGTHS {
            let mut other = whole.clone();
            other[at] += 4;
            assert_eq!(from_windows(&other), refused, "a length at {at}");
        }
        // Cut anywhere, or saying it ends before its secret does.
        for end in DATA_TYPE + 1..COOKIE_SECRET.end {
            assert_eq!(from_windows(&whole[..end]), refused, "cut at {end}");
            let mut short = whole.clone();
            short[..2].copy_from_slice(&u16::try_from(end).expect("small").to_le_bytes());
            assert_eq!(from_windows(&short), refused, "said to end at {end}");
        }
    }

    /// A redirection ends the session, in either of its forms; one that is
    /// only for information is left out, whatever stands around it.
    #[test]
    fn a_redirection_never_reaches_the_page() {
        let refused = Err(Refusal::Redirection);
        let password = b"p\0w\0\0\0";
        assert!(holds(&redirection(false), password), "the test sends a password");
        assert_eq!(from_windows(&redirection(false)), refused);
        assert_eq!(from_windows(&redirection(true)), Ok(Some(Vec::new())));
        // Servers built on FreeRDP give it the version other PDUs have.
        for information in [false, true] {
            let mut versioned = redirection(information);
            versioned[2] |= 0x10;
            let expected = if information {
                Ok(Some(Vec::new()))
            } else {
                refused.clone()
            };
            assert_eq!(from_windows(&versioned), expected);
        }
        let other = share(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll));
        let among = [&other[..], &redirection(true), &other].concat();
        assert_eq!(from_windows(&among), Ok(Some([&other[..], &other].concat())));
        assert_eq!(from_windows(&[&other[..], &redirection(false)].concat()), refused);
        assert_eq!(from_windows(&redirection(true)[..20]), refused, "cut");
        // The older form, behind a Basic Security Header; licensing has one too.
        let older = [&0x0400u16.to_le_bytes()[..], &[0; 30]].concat();
        assert_eq!(from_windows(&older), refused);
        for flags in [
            SEC_LICENSE_PKT,
            SEC_LICENSE_PKT | 0x0200,
            SEC_LICENSE_PKT | SEC_REDIRECTION_PKT,
        ] {
            let licence = [&flags.to_le_bytes()[..], &[0, 0, 0xFF, 0x03, 0x10, 0, 7, 0, 0, 0]].concat();
            assert_eq!(from_windows(&licence), Ok(None), "{flags:#x}");
        }
    }

    /// Everything else passes as it came, whole, cut, or with a length that
    /// says nothing.
    #[test]
    fn the_rest_passes_as_it_came() {
        let other = share(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll));
        let update = share_data(ShareDataPdu::Update(vec![0xAA; 300]));
        // VirtualBox says 24 bytes of a pointer; what follows are its pixels,
        // which may look like anything.
        let shape = |kind| {
            let body = [&[kind, 0, 0, 0, 24, 0][..], &redirection(false)].concat();
            let mut pointer = share_data(ShareDataPdu::Pointer(body));
            pointer[..2].copy_from_slice(&[24, 0]);
            pointer
        };
        for sent in [
            Vec::new(),
            vec![1],
            vec![6, 0, 0x16],
            other.clone(),
            [&other[..], &update, &other].concat(),
            update[..100].to_vec(),
            [&[0, 0][..], &update[2..]].concat(),
            [&other[..], &[1, 2, 3]].concat(),
            shape(6),
            shape(8),
        ] {
            assert_eq!(from_windows(&sent), Ok(None), "{sent:?}");
        }
    }
}
