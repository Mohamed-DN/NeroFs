# NeroFS Plugin Exception, version 1.0

Copyright (C) 2026 Mohamed-DN and NeroFS contributors

This is an additional permission under section 7 of the GNU Affero General Public License,
version 3 ("AGPL-3.0"). It applies to NeroFS, which is licensed under AGPL-3.0-only (see
`LICENSE`). It adds permissions; it takes none away.

## Why this exception exists

NeroFS wants a healthy ecosystem of plugins. Plugin authors should not have to wonder whether
writing a plugin for NeroFS forces their plugin under the AGPL. NeroFS itself stays under the
AGPL: whoever modifies NeroFS and distributes it, or offers it to others over a network, must
share those changes.

## 1. Definitions

- **"NeroFS"** means the work licensed under AGPL-3.0-only in this repository, including any
  modified version of it.
- **"Plugin Interface"** means the plugin interface definition files published by the NeroFS
  project (WebAssembly WIT worlds and protocol buffer packages, located in the `plugin-interfaces/`
  directory of the NeroFS source tree) together with the protocol behavior that the NeroFS plugin
  host exposes through them. These files are themselves licensed under Apache-2.0.
- **"Independent Plugin"** means a work that
  1. interacts with NeroFS only through the Plugin Interface, either as a WebAssembly component
     loaded by the NeroFS plugin host or as a separate operating-system process that communicates
     with NeroFS over the published plugin protocol; and
  2. does not contain, and is not based on, any part of NeroFS other than material that is itself
     licensed under Apache-2.0 (such as the Plugin Interface files and the plugin conformance kit).

## 2. Permission

As a special exception, the copyright holders of NeroFS give you permission to write, run, modify
and convey Independent Plugins under terms of your choice, and to have NeroFS load, run and
communicate with them through the Plugin Interface, without those terms having to be the AGPL-3.0
and without NeroFS's AGPL-3.0 obligations extending to the Independent Plugin. You may also convey
an Independent Plugin together with NeroFS, as long as NeroFS itself is conveyed under the terms
of the AGPL-3.0 (with or without this exception).

## 3. What this exception does not cover

- NeroFS itself, and any modification of it, stays under AGPL-3.0-only, including its section 13
  (remote network interaction).
- Built-in plugins that are compiled into the NeroFS program are part of NeroFS and are not
  Independent Plugins.
- Code loaded into the NeroFS process as native code (for example a shared library) is not an
  Independent Plugin.
- This exception does not grant any rights to third-party components that an Independent Plugin
  uses; their own licenses apply.

## 4. Removing the exception

As section 7 of the AGPL-3.0 allows, if you modify NeroFS you may remove this exception from your
version, in which case your version is under AGPL-3.0-only without it. If you keep it, you must
keep this file unchanged and keep it next to the `LICENSE` file.

## 5. Identification

Source files of NeroFS carry this line below the SPDX and copyright lines:

```text
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
```
