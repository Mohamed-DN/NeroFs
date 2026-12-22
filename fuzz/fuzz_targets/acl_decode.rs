// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the WP-2.4c ACL codec and model. Input: 8 parameter bytes (mode, principal and
//! object ids, child id, options), then the bytes given to `Acl::decode`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nerofs_core::principal::{OpaqueSid, Principal};
use nerofs_metadata::acl::{AceMask, AceWho, Acl, WindowsAce};

fuzz_target!(|data: &[u8]| {
    let Some((params, bytes)) = data.split_first_chunk::<8>() else {
        let _ = Acl::decode(data);
        return;
    };
    let Ok(acl) = Acl::decode(bytes) else {
        return;
    };
    assert_eq!(acl.encode().ok().as_deref(), Some(bytes));

    let [mode_hi, mode_lo, uid, gid, owner, group, child, options] = params.map(u32::from);
    let mode = (mode_hi << 8) | mode_lo;
    let is_dir = options & 1 != 0;
    let settable_on_dir = acl.validate_for(true).is_ok();
    let _ = acl.validate_for(false);
    let _ = acl.to_mode();

    // Some inputs give the principal the first SID the ACL names.
    let sids: Vec<OpaqueSid> = acl
        .aces()
        .iter()
        .filter_map(|ace| match &ace.who {
            AceWho::Sid(sid) if options & 2 != 0 => Some(sid.clone()),
            _ => None,
        })
        .take(1)
        .collect();
    let principal = Principal::new(uid, gid, &[child]).and_then(|p| p.with_sids(sids));
    assert!(principal.is_ok());
    if let Ok(p) = principal {
        let decision = acl.decide(&p, owner, group, is_dir);
        assert!(!decision.allowed.intersects(decision.denied));
        assert_eq!(
            acl.evaluate(&p, owner, group, is_dir, AceMask::ALL),
            decision.allowed == AceMask::ALL
        );
    }

    let changed = acl.apply_chmod(mode, is_dir).ok();
    if let Some(changed) = &changed {
        assert_eq!(changed.validate(), Ok(()));
        assert_eq!(changed.to_mode(), mode & 0o777);
        let again = changed.apply_chmod(mode, is_dir).ok();
        assert_eq!(again.as_ref(), Some(changed));
    }

    for child_is_dir in [false, true] {
        let inherited = acl.inherit_for_child(child_is_dir, child, gid).ok();
        if let Some(changed) = &changed {
            // Chmod never changes what children inherit (R-2.4c-4).
            let after = changed.inherit_for_child(child_is_dir, child, gid).ok();
            assert_eq!(after, inherited);
        }
        if settable_on_dir {
            // A create below an accepted directory ACL never fails (R-2.4c-2).
            assert!(inherited.is_some());
        }
        if let Some(Some(inherited)) = inherited {
            assert_eq!(inherited.validate(), Ok(()));
            if settable_on_dir {
                assert_eq!(inherited.validate_for(child_is_dir), Ok(()));
                assert!(inherited.apply_chmod(mode, child_is_dir).is_ok());
            }
        }
    }

    for ace in acl.aces() {
        if let Ok(windows) = WindowsAce::from_nfs4(ace) {
            assert_eq!(windows.to_nfs4().as_ref(), Ok(ace));
        }
        // The same trustee and mask with the parameters as header bytes.
        if let AceWho::Sid(sid) = &ace.who {
            let windows = WindowsAce {
                ace_type: params[7],
                ace_flags: params[0],
                mask: ace.mask.bits() | (mode_lo << 24),
                sid: sid.clone(),
            };
            if let Ok(nfs4) = windows.to_nfs4() {
                assert_eq!(WindowsAce::from_nfs4(&nfs4), Ok(windows));
            }
        }
    }
});
