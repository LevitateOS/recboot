const RECIPE_API = 1;
// recboot, the boot loader on the ESP and the firmware's boot entry. The archive also
// holds usr/bin/recinit-boot, which starts the computer: it stays a file of the system,
// so FILES does not name it.
//
// PACKAGE.version and the url and sha256 of SOURCES are filled in by whoever makes a
// system or publishes an update. Recipe starts nothing to install this.
const NEEDS = #{
    outputs: #{ system: "directory" },
    network: ["github.com:443", "release-assets.githubusercontent.com:443", "objects.githubusercontent.com:443"],
    network_max_bytes: 33554432,
};

const ABOUT = #{
    kind: "system",
    part_of_system: true,
    category: "utilities",
    libc: ["glibc", "musl"],
    details: "recboot keeps the boot loader and the boot entry of this computer in order.",
    homepage: "https://github.com/LevitateOS/recboot",
    license: "MIT OR Apache-2.0",
};

const PACKAGE = #{ name: "recboot", version: "0.0.0", description: "The boot loader and the boot entry" };

const SOURCES = #{
    glibc: #{
        url: "https://github.com/LevitateOS/prebuilt/releases/download/unfilled/recboot-systemd.tar.gz",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        strip: false,
        libc: "glibc",
    },
    musl: #{
        url: "https://github.com/LevitateOS/prebuilt/releases/download/unfilled/recboot-openrc.tar.gz",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        strip: false,
        libc: "musl",
    },
};

const FILES = [
    ["glibc/usr/bin/recboot", "usr/bin/recboot", 0o755],
    ["glibc/usr/lib/systemd/system/recboot-refresh.service", "usr/lib/systemd/system/recboot-refresh.service", 0o644],
    ["glibc/usr/lib/systemd/system/multi-user.target.wants/", "usr/lib/systemd/system/multi-user.target.wants/"],
    ["glibc/usr/share/licenses/recboot/LICENSE-MIT", "usr/share/licenses/recboot/LICENSE-MIT", 0o644],
    ["glibc/usr/share/licenses/recboot/LICENSE-APACHE", "usr/share/licenses/recboot/LICENSE-APACHE", 0o644],
    ["glibc/usr/share/licenses/recboot/THIRD-PARTY-LICENSES.txt", "usr/share/licenses/recboot/THIRD-PARTY-LICENSES.txt", 0o644],
    ["musl/usr/bin/recboot", "usr/bin/recboot", 0o755],
    ["musl/usr/bin/rec-power", "usr/bin/rec-power", 0o755],
    ["musl/etc/init.d/recboot-refresh", "etc/init.d/recboot-refresh", 0o755],
    ["musl/etc/runlevels/default/", "etc/runlevels/default/"],
    ["musl/usr/share/licenses/recboot/LICENSE-MIT", "usr/share/licenses/recboot/LICENSE-MIT", 0o644],
    ["musl/usr/share/licenses/recboot/LICENSE-APACHE", "usr/share/licenses/recboot/LICENSE-APACHE", 0o644],
    ["musl/usr/share/licenses/recboot/THIRD-PARTY-LICENSES.txt", "usr/share/licenses/recboot/THIRD-PARTY-LICENSES.txt", 0o644],
];
