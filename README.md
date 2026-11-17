# Namespace Inspector

**Expose. Explore. Explain.**

Namespace Inspector is a read-only Linux namespace identity and process-membership browser built directly on procfs namespace references and nsfs relationship ioctls.

Current release: **0.0.14**

Repository: <https://github.com/linspectacles/namespace-inspector>

<p align="center">
  <a href="https://github.com/brunonlinespace/brunonlinespace/blob/main/linspectacles/namespace-inspector.png">
    <img
      src="https://raw.githubusercontent.com/brunonlinespace/brunonlinespace/main/linspectacles/namespace-inspector.png"
      alt="Namespace Inspector screenshot"
      width="900"
    >
  </a>
</p>

## What Namespace Inspector is

Namespace Inspector shows the namespace identities that can be discovered from **currently accessible processes** and the inverse relationship from processes back to their namespaces.

Namespace Inspector grew partly from the **Microsoft Sysinternals WinObj** idea of making otherwise hidden operating-system object relationships visible. Its implementation is entirely Linux-native, using procfs namespace references and nsfs relationships, and it never enters or modifies a namespace.

It does not claim that `/proc` provides a universal registry of every namespace object: a namespace kept alive only through some other reference may not appear in the inventory.

## Highlights

- **Namespaces** view deduplicates namespace identities from visible process memberships.
- **Processes** view shows each accessible process and its current namespace identities.
- Covers Mount, PID, Network, IPC, UTS, User, Cgroup and Time namespace references where present.
- **Members…** lists all visible process members of the selected namespace from the already-acquired snapshot.
- Namespace IDs come directly from `/proc/<pid>/ns/*` references.
- Minimal process identity and PID-reuse protection from procfs.
- Selected-namespace relationship metadata can use read-only nsfs `NS_GET_PARENT` / `NS_GET_USERNS` ioctls.
- Common snapshot keeps Namespaces and Processes views consistent.
- No `setns()`, `unshare()` or namespace entry.
- No dependency on `lsns`, `nsenter`, `ip netns`, container tools, systemd tools or journal parsing.

## Views

### Namespaces

Each unique namespace identity is shown once, with type, namespace ID, number of visible members and a representative process. Optional columns expose representative user/UID and the namespace handle text.

### Processes

The inverse view shows accessible processes and their current namespace identities. Both views derive from one common acquisition snapshot.

### Members

**Members…** does not rescan the system. It presents the complete visible process-member list for the selected namespace from the already-collected snapshot.

## Data sources

Primary discovery uses:

- `/proc/<pid>/ns/*`
- `/proc/<pid>/comm`
- `/proc/<pid>/status`
- `/proc/<pid>/stat`

Selected-namespace relationship metadata may use read-only nsfs `NS_GET_PARENT` and `NS_GET_USERNS` ioctls where supported.

## Interface and export

The two main inventories have search/filtering, sortable/configurable columns and Metadata Details. Refresh rebuilds the common namespace/process snapshot. Options provides Appearance, Sources, Export and About.

## Read-only guarantees

Namespace Inspector never calls `setns()` or `unshare()`, never enters another namespace, and has no privileged or mutating path.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details layout | `Ctrl+L` |
| Refresh active inventory / snapshot | `Shift+F5` |
| Options | `Ctrl+/` |

The in-application interface remains authoritative for context-specific actions that do not have a global shortcut.

## Running from source

The current source is directly runnable on Linux. Runtime requirements are deliberately kept separate from distribution packaging:

- Python 3.
- PyQt6 for the graphical interface.
- Linux with procfs namespace references; nsfs relationship metadata is optional and depends on kernel support/access.

A local virtual environment is a straightforward way to run the applet without installing its Python GUI dependency into the system Python environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_namespace_inspector/standalone.py
```

If PyQt6 is already provided by the Python environment you intend to use, the virtual-environment step is optional.

The standalone launcher is the canonical direct source entrypoint in this source package.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_namespace_inspector/
├── __init__.py
├── standalone.py
├── LICENSE
├── applet.json
├── README.md
└── namespace_inspector/
    ├── applet.py
    ├── _support.py
    ├── namespace_data.py
    └── icon.png
```

`applet.json` provides the LinSpectacles applet identity and entrypoint metadata, while `create_applet()` in `applet.py` provides the host-loadable widget factory. `standalone.py` launches the same applet as an independent window.

## Configuration

UI preferences are stored through Qt `QSettings` under the `brunonlinespace` organisation and the applet’s application name. The exact persisted presentation fields depend on the applet, but are limited to UI/inspection presentation state such as view/filter choices, columns, sorting, splitter/layout state and Metadata Details where implemented.

The applet does not use configuration persistence as a path to modify the inspected Linux subsystem.

## Scope

Namespace Inspector owns namespace identity and visible process membership. The contents of network, IPC, mount or other namespaces belong to their specialist inspectors.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- Repository: <https://github.com/linspectacles/namespace-inspector>
- Issues: <https://github.com/linspectacles/namespace-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/namespace-inspector">
    <img
      src="namespace_inspector/icon.png"
      alt="Namespace Inspector"
      width="256"
    >
  </a>
</p>
