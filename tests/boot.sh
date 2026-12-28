#!/bin/bash
# Boots a release's kernel and init under QEMU with KVM and checks what the
# init does (docs/interface.md), one machine per case. The root disk of
# the run cases is made as an agent makes it: the feature image's layers
# unpacked by the init's unpack mode onto an empty ext4 disk.
#
#   tests/boot.sh [RELEASE_DIR]
#
# RELEASE_DIR holds bzImage and initramfs.cpio.zst (default:
# out/<RELEASE>/ of this tree, as scripts/build.sh leaves it). Needs
# podman, qemu-system-x86_64, /dev/kvm, mkfs.ext4, debugfs, python3, gzip
# and zstd. There is no
# vsock device here, so the reports are read from the serial console (the
# agent's fallback); the stop command's signals and its escalation to
# SIGKILL are covered by the unit tests (init/src/supervise.rs); that a
# namespace's PID 1 drops a signal it has no handler for is the kernel's.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
release_dir=${1:-${repo}/out/$(cat "${repo}/RELEASE")}
kernel=${release_dir}/bzImage
initrd=${release_dir}/initramfs.cpio.zst
case_timeout=30
unpack_timeout=120
init_system_timeout=60

die() {
    echo "boot.sh: $*" >&2
    exit 1
}

for tool in podman qemu-system-x86_64 mkfs.ext4 debugfs timeout python3 gzip zstd; do
    command -v "${tool}" > /dev/null || die "${tool} is not installed"
done
[[ -f ${kernel} && -f ${initrd} ]] || die "no bzImage and initramfs.cpio.zst in ${release_dir} (run scripts/build.sh)"
[[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not usable"

work=$(mktemp -d "${TMPDIR:-/tmp}/kernel-linux-boot.XXXXXX")
cleanup() {
    rm -rf "${work}" 2> /dev/null || podman unshare rm -rf "${work}"
}
trap cleanup EXIT

# The feature image, tagged by its inputs, exported as an OCI layout: its
# layer blobs and their media types, as an agent downloads them.
features=${repo}/tests/features
tag=$(cat "${features}/Containerfile" "${features}/features.sh" "${features}/seccomp-test.c" "${features}/mptcp-test.c" "${features}/uar-test.c" "${features}/ntp-responder.c" "${features}/direct-access-test.c" | sha256sum | cut -c1-64)
image=localhost/kernel-linux-features:${tag}
if ! podman image exists "${image}"; then
    echo "boot.sh: building ${image}"
    podman build -q -t "${image}" "${features}" > /dev/null
fi
podman save -q --format oci-dir -o "${work}/oci" "${image}"

# layers_disk DISK CONFIG [--digest-of-last WRONG] FILE:MEDIA_TYPE...: writes
# the blobs one after the other to DISK, padded to a whole sector as a
# block device is, and the unpack config naming them to CONFIG.
layers_disk() {
    python3 - "$@" << 'PYTHON'
import hashlib, json, sys
disk, config, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
wrong = None
if rest[:1] == ["--wrong-last-digest"]:
    wrong, rest = True, rest[1:]
layers = []
with open(disk, "wb") as out:
    for item in rest:
        path, media_type = item.split(":", 1)
        digest, size = hashlib.sha256(), 0
        with open(path, "rb") as blob:
            while chunk := blob.read(1 << 20):
                digest.update(chunk)
                out.write(chunk)
                size += len(chunk)
        layers.append({"media_type": media_type, "digest": "sha256:" + digest.hexdigest(), "size": size})
    out.write(b"\0" * (-out.tell() % 512))
if wrong:
    layers[-1]["digest"] = "sha256:" + "0" * 64
with open(config, "w") as out:
    json.dump({"version": 2, "mode": "unpack", "layers": layers}, out)
PYTHON
}

# The image's layers from its manifest, as FILE:MEDIA_TYPE words.
image_layers=$(python3 - "${work}/oci" << 'PYTHON'
import json, sys
oci = sys.argv[1]
def blob(digest):
    return f"{oci}/blobs/{digest.replace(':', '/')}"
index = json.load(open(f"{oci}/index.json"))
manifest = json.load(open(blob(index["manifests"][0]["digest"])))
for layer in manifest["layers"]:
    print(f"{blob(layer['digest'])}:{layer['mediaType']}")
PYTHON
)
mapfile -t image_layers <<< "${image_layers}"

# tar_layer OUT SPEC...: a layer written as an image builder writes one,
# owned by root, from SPECs: dir:PATH:MODE, file:PATH:MODE:TEXT,
# link:PATH:TARGET, hard:PATH:TARGET (a hard link), chr:PATH:MAJOR:MINOR,
# fifo:PATH (a whiteout is a file named .wh.NAME); owner:UID:GID owns the
# entries after it so.
tar_layer() {
    python3 - "$@" << 'PYTHON'
import io, sys, tarfile
uid = gid = 0
with tarfile.open(sys.argv[1], "w", format=tarfile.PAX_FORMAT) as out:
    for spec in sys.argv[2:]:
        kind, path, *rest = spec.split(":", 3)
        if kind == "owner":
            uid, gid = int(path), int(rest[0])
            continue
        info = tarfile.TarInfo(path)
        info.uid, info.gid = uid, gid
        info.mtime = 1700000000
        data = None
        if kind == "dir":
            info.type, info.mode = tarfile.DIRTYPE, int(rest[0], 8)
        elif kind == "file":
            data = rest[1].encode()
            info.mode, info.size = int(rest[0], 8), len(data)
        elif kind == "link":
            info.type, info.linkname, info.mode = tarfile.SYMTYPE, rest[0], 0o777
        elif kind == "hard":
            info.type, info.linkname, info.mode = tarfile.LNKTYPE, rest[0], 0o644
        elif kind == "chr":
            info.type, info.devmajor, info.devminor, info.mode = tarfile.CHRTYPE, int(rest[0]), int(rest[1]), 0o666
        elif kind == "fifo":
            info.type, info.mode = tarfile.FIFOTYPE, 0o644
        out.addfile(info, io.BytesIO(data) if data is not None else None)
PYTHON
}

# The run cases' fixture, a last layer over the image: the disk's
# /etc/resolv.conf is a symbolic link into /run, as Debian's and Ubuntu's
# are (it dangles once /run is a tmpfs, so a mount that followed it would
# fail), its /etc/hosts has known contents and it has no /etc/hostname
# (a whiteout), so case 4 can show the init writes through none of them.
# root's ~/.ssh/authorized_keys is a symbolic link to /etc/shadow, so case
# 7 can show the keys replace the link instead of writing through it.
# Its /run/app, owned by nobody, holds a file, and /data has no vol, so
# case 11 can show the process finds the image's /run and the volume
# path. zstd-compressed, as the image's own layers are gzip.
disk_hosts='# the disk'"'"'s own hosts file'
resolv_link=../run/systemd/resolve/stub-resolv.conf
tar_layer "${work}/fixture.tar" \
    "file:etc/.wh.hostname:0644:" \
    "file:etc/hosts:0644:${disk_hosts}"$'\n' \
    "link:etc/resolv.conf:${resolv_link}" \
    "dir:root/.ssh:0700" \
    "link:root/.ssh/authorized_keys:/etc/shadow" \
    "dir:run/ghostrack:0755" \
    "file:run/ghostrack/identity:0644:from-the-image" \
    "dir:data:0755" \
    "owner:65534:65534" \
    "dir:run/app:0750" \
    "file:run/app/seed:0640:from-the-image"
zstd -q -19 --rm "${work}/fixture.tar" -o "${work}/fixture.tar.zst"
fixture=${work}/fixture.tar.zst:application/vnd.oci.image.layer.v1.tar+zstd
layers_disk "${work}/layers.img" "${work}/unpack.json" "${image_layers[@]}" "${fixture}"

network='gh.ip4=10.115.0.15/24 gh.gw4=10.115.0.1 gh.ip6=fd15:115::15/64 gh.gw6=fd15:115::1 gh.dns=10.115.0.3 gh.mtu=1500 gh.vsock=1024'
default_cmdline="console=ttyS0 quiet gh.v=1 gh.hostname=case-host ${network}"
v2_cmdline="console=ttyS0 quiet gh.v=2 gh.hostname=case-host ${network}"
v3_cmdline="console=ttyS0 quiet gh.v=3 gh.hostname=case-host ${network}"
v5_cmdline="console=ttyS0 quiet gh.v=5 gh.hostname=case-host ${network}"
v6_cmdline="console=ttyS0 quiet gh.v=6 gh.hostname=case-host ${network}"
v7_cmdline="console=ttyS0 quiet gh.v=7 gh.hostname=case-host ${network}"
unpack_cmdline=${v2_cmdline}

failures=0
case_dir=
# The fw_cfg entry each boot's config is given as, and further -fw_cfg
# arguments; a case may set either for its boots.
config_entry=opt/ghostrack/config
extra_fw_cfg=()

# More QEMU arguments for the next boots (state disks, a second NIC).
qemu_extra=()
# The guest's CPU model: the host's with its unmigratable features, as the
# agents' libvirt domains ask (host-passthrough, migratable='off'). On a
# host with an invariant TSC the guest then has invtsc and keeps time on
# the tsc clocksource, as a production guest does (the NTP case takes
# kvmclock away).
default_cpu=host,migratable=off
qemu_cpu=${default_cpu}

fail() {
    echo "  FAIL: $*"
    failures=$((failures + 1))
}

# qemu CMDLINE TIMEOUT DISK [LAYERS_DISK [MEMORY_MIB [OUTPUT]]]: boots the
# machine of $case_dir with the config $case_dir/config.json; the serial
# console lands in $case_dir/serial.log, hvc0 in $case_dir/hvc.log. QEMU
# must exit by itself (the init's power-off) within TIMEOUT seconds.
# OUTPUT defaults to hvc; serial omits hvc0 to exercise the fallback.
qemu() {
    local cmdline=$1 timeout=$2 disk=$3 layers=${4:-} memory=${5:-256} rc=0
    local layers_args=() output_args=()
    if [[ ${6:-hvc} == hvc ]]; then
        output_args=(-device "virtio-serial-pci,id=serial0"
            -chardev "file,id=hvc,path=${case_dir}/hvc.log"
            -device "virtconsole,chardev=hvc")
    fi
    if [[ -n ${layers} ]]; then
        local drive="file=${layers},format=raw,if=none,id=layers,readonly=on"
        layers_args=(-drive "${drive}" -device "virtio-blk-pci,drive=layers")
    fi
    timeout "${timeout}" qemu-system-x86_64 \
        -M pc -enable-kvm -cpu "${qemu_cpu}" -m "${memory}" -smp 1 -nodefaults -no-user-config \
        -display none -no-reboot \
        -kernel "${kernel}" -initrd "${initrd}" -append "${cmdline}" \
        -serial "file:${case_dir}/serial.log" \
        "${output_args[@]}" \
        -drive "file=${disk},format=raw,if=none,id=disk" \
        -device virtio-blk-pci,drive=disk \
        "${layers_args[@]}" \
        "${qemu_extra[@]}" \
        -netdev user,id=net0,restrict=on,ipv4=on,net=10.115.0.0/24,host=10.115.0.1,dns=10.115.0.3,ipv6=on,ipv6-net=fd15:115::/64,ipv6-host=fd15:115::1 \
        -device virtio-net-pci,netdev=net0 \
        -object rng-random,id=rng0,filename=/dev/urandom \
        -device virtio-rng-pci,rng=rng0 \
        -fw_cfg "name=${config_entry},file=${case_dir}/config.json" \
        "${extra_fw_cfg[@]}" \
        || rc=$?
    touch "${case_dir}/serial.log" "${case_dir}/hvc.log"
    if [[ ${rc} == 124 ]]; then
        fail "${case_dir##*/}: QEMU did not exit within ${timeout} s (no power-off)"
    elif [[ ${rc} != 0 ]]; then
        fail "${case_dir##*/}: QEMU exited with ${rc}"
    fi
}

new_case() {
    case_dir=${work}/$1
    mkdir "${case_dir}"
    printf '%s' "$2" > "${case_dir}/config.json"
    echo "boot.sh: case $1"
}

# boot NAME CONFIG_JSON [CMDLINE [OUTPUT]]: boots a fresh copy of the unpacked disk
# with the config.
boot() {
    new_case "$1" "$2"
    cp --sparse=always "${work}/disk.img" "${case_dir}/disk.img"
    qemu "${3:-${default_cmdline}}" "${case_timeout}" "${case_dir}/disk.img" "" 256 "${4:-hvc}"
}

# unpack_boot NAME CONFIG_FILE LAYERS_DISK [DISK_MIB [MEMORY_MIB [ROOT_DISK]]]:
# boots in the unpack mode onto a new, empty ext4 disk (or a copy of
# ROOT_DISK), as the agent does for a new instance; the result is
# $case_dir/disk.img.
unpack_boot() {
    new_case "$1" "$(cat "$2")"
    if [[ -n ${6:-} ]]; then
        cp --sparse=always "$6" "${case_dir}/disk.img"
    else
        mkfs.ext4 -q -F -L root -E root_owner=0:0 "${case_dir}/disk.img" "${4:-256}M" > /dev/null
    fi
    qemu "${unpack_cmdline}" "${unpack_timeout}" "${case_dir}/disk.img" "$3" "${5:-256}"
}

# The one exited report on the serial console.
exited_report() {
    grep -a -o 'ghostrack-init: report {"v":[0-9]*,"event":"exited".*}' "${case_dir}/serial.log" | sed 's/^ghostrack-init: report //' || true
}

expect_report() {
    local want=$1 got count
    got=$(exited_report)
    count=$(grep -a -c '"event":"exited"' "${case_dir}/serial.log" || true)
    [[ ${count} == 1 ]] || fail "expected one exited report, found ${count}"
    [[ ${got} == *"${want}"* ]] || fail "expected a report with ${want}, got: ${got:-none}"
}

expect_no_report() {
    if grep -a -q '"event":"exited"' "${case_dir}/serial.log"; then
        fail "expected no exited report, got: $(exited_report)"
    fi
}

expect_started() {
    local v=${1:-1}
    grep -a -q "ghostrack-init: report {\"v\":${v},\"event\":\"started\",\"pid\":[0-9]*,\"monotonic_ms\":[0-9]*}" "${case_dir}/serial.log" \
        || fail "no started report"
}

expect_line() {
    local file=$1 line=$2
    grep -a -q -x -F -- "${line}" "${case_dir}/${file}" || fail "${file} lacks the line: ${line}"
}

expect_absent() {
    local file=$1 text=$2
    if grep -a -q -F -- "${text}" "${case_dir}/${file}"; then
        fail "${file} shows ${text}"
    fi
}

show_logs() {
    if [[ ${failures} != "$1" ]]; then
        echo "  --- serial console ---"
        sed 's/^/  | /' "${case_dir}/serial.log" | tail -n 40
        echo "  --- hvc0 ---"
        sed 's/^/  | /' "${case_dir}/hvc.log" | tail -n 40
    fi
}

# debugfs_ls DISK DIR: the names in DIR on the disk, sorted, one a line.
debugfs_ls() {
    debugfs -R "ls -p $2" "$1" 2> /dev/null | awk -F/ 'NF > 6 && $6 != "." && $6 != ".." { print $6 }' | sort
}

# U1. The unpack mode: the feature image's layers and the fixture onto an
# empty disk, a version-2 report, the power-off; the file capability and
# the setuid bit are kept. The run cases below boot copies of this disk.
before=${failures}
unpack_boot unpack "${work}/unpack.json" "${work}/layers.img"
expect_report '{"v":2,"event":"exited","code":0,"signal":null,"reason":"unpacked"}'
expect_absent serial.log '"event":"started"'
cp --sparse=always "${case_dir}/disk.img" "${work}/disk.img"
caps=$(debugfs -R 'ea_list /usr/local/bin/ping-cap' "${work}/disk.img" 2> /dev/null)
[[ ${caps} == *security.capability* ]] || fail "ping-cap lost its security.capability: ${caps}"
setuid=$(debugfs -R 'stat /usr/local/bin/setuid-test' "${work}/disk.img" 2> /dev/null)
[[ ${setuid} == *"Mode:  04755"* && ${setuid} == *"User:     0"* ]] \
    || fail "setuid-test is not mode 04755 owned by root: ${setuid}"
debugfs -R 'stat /etc/hostname' "${work}/disk.img" 2>&1 | grep -q 'File not found' \
    || fail "the fixture's whiteout left /etc/hostname"
show_logs "${before}"
disk_shadow=$(debugfs -R 'cat /etc/shadow' "${work}/disk.img" 2> /dev/null)
[[ -n ${disk_shadow} ]] || die "the disk has no /etc/shadow"

# U2. A whiteout and an opaque directory across two layers, as the OCI
# rules have them; device nodes and FIFOs are made.
before=${failures}
tar_layer "${work}/lower.tar" \
    "dir:wo:0755" "file:wo/a/x:0644:x" "file:wo/a/sub/y:0644:y" \
    "file:wo/b/z:0644:z" "file:wo/gone:0644:g" "file:wo/keep:0644:k"
tar_layer "${work}/upper.tar" \
    "file:wo/a/early:0644:e" "file:wo/a/.wh..wh..opq:0644:" "file:wo/a/new:0644:n" \
    "file:wo/.wh.b:0644:" "file:wo/.wh.gone:0644:" "chr:wo/null:1:3" "fifo:wo/fifo"
gzip -n -9 "${work}/upper.tar"
layers_disk "${work}/wo-layers.img" "${work}/wo.json" \
    "${work}/lower.tar:application/vnd.oci.image.layer.v1.tar" \
    "${work}/upper.tar.gz:application/vnd.docker.image.rootfs.diff.tar.gzip"
unpack_boot whiteouts "${work}/wo.json" "${work}/wo-layers.img" 64
expect_report '"reason":"unpacked"'
[[ $(debugfs_ls "${case_dir}/disk.img" /wo | tr '\n' ' ') == 'a fifo keep null ' ]] \
    || fail "/wo holds: $(debugfs_ls "${case_dir}/disk.img" /wo | tr '\n' ' ')"
[[ $(debugfs_ls "${case_dir}/disk.img" /wo/a | tr '\n' ' ') == 'early new ' ]] \
    || fail "/wo/a holds: $(debugfs_ls "${case_dir}/disk.img" /wo/a | tr '\n' ' ')"
null=$(debugfs -R 'stat /wo/null' "${case_dir}/disk.img" 2> /dev/null)
[[ ${null} == *"Type: character special"* && ${null} == *"Device major/minor number: 01:03"* ]] \
    || fail "/wo/null is not the character device 1:3: ${null}"
show_logs "${before}"

# U3. A wrong digest: an error naming the layer, nothing started.
before=${failures}
layers_disk "${work}/bad-layers.img" "${work}/bad.json" --wrong-last-digest "${image_layers[@]}" "${fixture}"
unpack_boot wrong-digest "${work}/bad.json" "${work}/bad-layers.img"
expect_report "\"reason\":\"error\",\"message\":\"layer ${#image_layers[@]}: its digest does not match\""
expect_absent serial.log '"event":"started"'
show_logs "${before}"

# U4. A root disk that is not empty: an error, the disk unchanged.
before=${failures}
unpack_boot not-empty "${work}/wo.json" "${work}/wo-layers.img" "" "" "${work}/disk.img"
expect_report '"v":2,"event":"exited","code":null,"signal":null,"reason":"error","message":"the root disk is not empty"'
cmp -s "${case_dir}/disk.img" "${work}/disk.img" || fail "the non-empty disk changed"
show_logs "${before}"

# U5. A layer larger than the guest's memory: 512 MiB that do not
# compress, at 192 MiB of RAM.
before=${failures}
mkdir "${work}/big"
head -c 512M /dev/urandom > "${work}/big/big"
tar --owner=0 --group=0 --numeric-owner -C "${work}/big" -cf - big | gzip -1 > "${work}/big.tar.gz"
layers_disk "${work}/big-layers.img" "${work}/big.json" "${work}/big.tar.gz:application/vnd.oci.image.layer.v1.tar+gzip"
rm -f "${work}/big.tar.gz"
unpack_boot big-layer "${work}/big.json" "${work}/big-layers.img" 1024 192
expect_report '"reason":"unpacked"'
rm -f "${work}/big-layers.img"
debugfs -R "dump /big ${case_dir}/big.out" "${case_dir}/disk.img" 2> /dev/null
cmp -s "${case_dir}/big.out" "${work}/big/big" || fail "the unpacked 512 MiB file differs"
rm -rf "${work}/big" "${case_dir}"
show_logs "${before}"

# U6–U12. Version 4's redeploy. Image A is the feature image with the
# fixture and a layer of its own (with /vol, a symbolic link to /data);
# image B is the feature image with another, whose /data is opaque and
# has a /data/db/file of its own.
v4_cmdline="console=ttyS0 quiet gh.v=4 gh.hostname=case-host ${network}"
# unpack_config IN OUT VERSION [KEEP_JSON]: IN's unpack config in VERSION,
# with "keep": KEEP_JSON when given.
unpack_config() {
    python3 - "$@" << 'PYTHON'
import json, sys
config = json.load(open(sys.argv[1]))
config["version"] = int(sys.argv[3])
if len(sys.argv) > 4:
    config["keep"] = json.loads(sys.argv[4])
json.dump(config, open(sys.argv[2], "w"))
PYTHON
}
tar_layer "${work}/a.tar" \
    "dir:data:0755" "file:data/db/file:0644:A" "file:etc/a-only:0644:a" \
    "file:usr/bin/tool:0755:a-tool" "link:vol:/data"
tar_layer "${work}/b.tar" \
    "file:data/.wh..wh..opq:0644:" "file:data/db/file:0644:B" "file:etc/b-only:0644:b" \
    "file:usr/local/bin/b-process:0755:echo image-b; cat /data/db/file; echo; ls /etc/a-only /usr/bin/tool 2>&1 || true"
layers_disk "${work}/a-layers.img" "${work}/a.json" "${image_layers[@]}" "${fixture}" \
    "${work}/a.tar:application/vnd.oci.image.layer.v1.tar"
layers_disk "${work}/b-layers.img" "${work}/b.json" "${image_layers[@]}" \
    "${work}/b.tar:application/vnd.oci.image.layer.v1.tar"
before=${failures}
unpack_boot image-a "${work}/a.json" "${work}/a-layers.img"
expect_report '"reason":"unpacked"'
mv "${case_dir}/disk.img" "${work}/a.img"
rm -f "${work}/a-layers.img"
show_logs "${before}"

# U6. A redeploy to image B keeping /data: /data is A's, everything else
# B's; lost+found stays; a version-4 report.
before=${failures}
unpack_config "${work}/b.json" "${work}/b-keep.json" 4 '["/data"]'
unpack_cmdline=${v4_cmdline}
unpack_boot redeploy "${work}/b-keep.json" "${work}/b-layers.img" "" "" "${work}/a.img"
unpack_cmdline=${v2_cmdline}
expect_report '{"v":4,"event":"exited","code":0,"signal":null,"reason":"unpacked"}'
grep -a -q 'ghostrack-init: cleared the root disk but for the kept paths' "${case_dir}/serial.log" \
    || fail "no line saying the root was cleared"
grep -a -q -E "ghostrack-init: layer ${#image_layers[@]}: kept paths: 2 entries skipped" "${case_dir}/serial.log" \
    || fail "no line counting B's skipped entries"
[[ $(debugfs -R 'cat /data/db/file' "${case_dir}/disk.img" 2> /dev/null) == A ]] \
    || fail "/data/db/file is not A's"
for gone in /etc/a-only /usr/bin/tool; do
    debugfs -R "stat ${gone}" "${case_dir}/disk.img" 2>&1 | grep -q 'File not found' \
        || fail "A's ${gone} survived the redeploy"
done
[[ $(debugfs -R 'cat /etc/b-only' "${case_dir}/disk.img" 2> /dev/null) == b ]] || fail "no /etc/b-only"
debugfs_ls "${case_dir}/disk.img" /usr/bin | grep -q -x env || fail "B's /usr/bin is missing"
debugfs_ls "${case_dir}/disk.img" / | grep -q -x lost+found || fail "lost+found is gone"
mv "${case_dir}/disk.img" "${work}/redeployed.img"
show_logs "${before}"

# U7. The run boot after the redeploy starts B's process, on A's /data.
before=${failures}
new_case redeployed-run '{"version":4,"argv":["/bin/sh","/usr/local/bin/b-process"]}'
mv "${work}/redeployed.img" "${case_dir}/disk.img"
qemu "${v4_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_started 4
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt image-b
expect_line console.txt A
expect_absent console.txt a-tool
expect_report '{"v":4,"event":"exited","code":0,"signal":null,"reason":"exited"}'
rm -f "${case_dir}/disk.img"
show_logs "${before}"

# U8. A redeploy keeping nothing replaces everything.
before=${failures}
unpack_config "${work}/b.json" "${work}/b-nothing.json" 4 '[]'
unpack_cmdline=${v4_cmdline}
unpack_boot redeploy-nothing "${work}/b-nothing.json" "${work}/b-layers.img" "" "" "${work}/a.img"
unpack_cmdline=${v2_cmdline}
expect_report '{"v":4,"event":"exited","code":0,"signal":null,"reason":"unpacked"}'
[[ $(debugfs -R 'cat /data/db/file' "${case_dir}/disk.img" 2> /dev/null) == B ]] \
    || fail "/data/db/file is not B's"
debugfs -R 'stat /etc/a-only' "${case_dir}/disk.img" 2>&1 | grep -q 'File not found' \
    || fail "A's /etc/a-only survived the redeploy"
rm -f "${case_dir}/disk.img"
show_logs "${before}"

# U9. A redeploy clears what an immutable or append-only flag guards (as
# a NixOS root's /var/empty): image A2 is the feature image with the
# fixture and a layer with such paths, the flags set on its disk; the
# redeploy to image B2 keeps /srv/data, whose immutable file keeps its
# flag, also when the clear removes another name of it (/kept-link, a
# hard link: the flags are the inode's), and B2's layer makes a file in
# /srv, which loses its own.
# inode_flags DISK PATH: the inode flags of PATH on the disk (0 when it is
# not there).
inode_flags() {
    local flags
    flags=$(debugfs -R "stat $2" "$1" 2> /dev/null | sed -n 's/.*Flags: \(0x[0-9a-f]*\).*/\1/p' | head -n 1)
    echo $((${flags:-0}))
}
# set_inode_flag DISK PATH FLAG: ORs FLAG into PATH's inode flags.
set_inode_flag() {
    local flags
    flags=$(($(inode_flags "$1" "$2") | $3))
    debugfs -w -R "set_inode_field $2 flags $(printf '0x%x' "${flags}")" "$1" > /dev/null 2>&1
    (($(inode_flags "$1" "$2") & $3)) || fail "flag $3 is not set on $2"
}
before=${failures}
tar_layer "${work}/a2.tar" \
    "dir:var:0755" "dir:var/empty:0511" "file:etc/immutable-file:0644:i" \
    "dir:appendonly:0755" "file:appendonly/f:0644:a" \
    "dir:srv:0755" "dir:srv/data:0755" "file:srv/data/f:0644:kept" "file:srv/other:0644:o" \
    "hard:kept-link:srv/data/f"
tar_layer "${work}/b2.tar" "dir:srv:0755" "file:srv/b-file:0644:b"
layers_disk "${work}/a2-layers.img" "${work}/a2.json" "${image_layers[@]}" "${fixture}" \
    "${work}/a2.tar:application/vnd.oci.image.layer.v1.tar"
layers_disk "${work}/b2-layers.img" "${work}/b2.json" "${image_layers[@]}" \
    "${work}/b2.tar:application/vnd.oci.image.layer.v1.tar"
unpack_boot image-a2 "${work}/a2.json" "${work}/a2-layers.img"
expect_report '"reason":"unpacked"'
for path in /var/empty /etc/immutable-file /srv /srv/data/f; do
    set_inode_flag "${case_dir}/disk.img" "${path}" 0x10
done
set_inode_flag "${case_dir}/disk.img" /appendonly 0x20
debugfs -R 'stat /srv/data/f' "${case_dir}/disk.img" 2> /dev/null | grep -q 'Links: 2' \
    || fail "/srv/data/f is not linked from /kept-link"
mv "${case_dir}/disk.img" "${work}/a2.img"
rm -f "${work}/a2-layers.img"
show_logs "${before}"
before=${failures}
unpack_config "${work}/b2.json" "${work}/b2-keep.json" 4 '["/srv/data"]'
unpack_cmdline=${v4_cmdline}
unpack_boot redeploy-immutable "${work}/b2-keep.json" "${work}/b2-layers.img" "" "" "${work}/a2.img"
unpack_cmdline=${v2_cmdline}
expect_report '{"v":4,"event":"exited","code":0,"signal":null,"reason":"unpacked"}'
grep -a -q 'ghostrack-init: cleared the root disk but for the kept paths' "${case_dir}/serial.log" \
    || fail "no line saying the root was cleared"
for gone in /etc/immutable-file /appendonly /srv/other /kept-link; do
    debugfs -R "stat ${gone}" "${case_dir}/disk.img" 2>&1 | grep -q 'File not found' \
        || fail "A2's ${gone} survived the redeploy"
done
# B2's image (Alpine) has a /var/empty of its own (0555), without the flag.
(($(inode_flags "${case_dir}/disk.img" /var/empty) & 0x10)) && fail "/var/empty is still immutable"
debugfs -R 'stat /var/empty' "${case_dir}/disk.img" 2> /dev/null | grep -q 'Mode:  0555' \
    || fail "/var/empty is not B2's"
[[ $(debugfs -R 'cat /srv/data/f' "${case_dir}/disk.img" 2> /dev/null) == kept ]] \
    || fail "/srv/data/f is not A2's"
(($(inode_flags "${case_dir}/disk.img" /srv/data/f) & 0x10)) || fail "/srv/data/f lost its immutable flag"
debugfs -R 'stat /srv/data/f' "${case_dir}/disk.img" 2> /dev/null | grep -q 'Links: 1' \
    || fail "/srv/data/f does not have one name left"
[[ $(debugfs -R 'cat /srv/b-file' "${case_dir}/disk.img" 2> /dev/null) == b ]] || fail "no /srv/b-file"
(($(inode_flags "${case_dir}/disk.img" /srv) & 0x10)) && fail "/srv is still immutable"
rm -f "${case_dir}/disk.img" "${work}/a2.img" "${work}/b2-layers.img"
show_logs "${before}"

# U10. keep in a version-3 config: an unknown field, the disk unchanged.
before=${failures}
unpack_config "${work}/b.json" "${work}/b-keep-v3.json" 3 '["/data"]'
unpack_cmdline=${v3_cmdline}
unpack_boot keep-v3 "${work}/b-keep-v3.json" "${work}/b-layers.img" "" "" "${work}/a.img"
unpack_cmdline=${v2_cmdline}
expect_report "\"v\":3,\"event\":\"exited\",\"code\":null,\"signal\":null,\"reason\":\"error\",\"message\":\"the config has an unknown field \`keep\`\""
cmp -s "${case_dir}/disk.img" "${work}/a.img" || fail "the disk changed"
rm -f "${case_dir}/disk.img"
show_logs "${before}"

# U11. A redeploy keeping a path that a symbolic link leads elsewhere
# (/vol/db, which is A's /data/db) is refused by the path's index, while
# the disk is read-only: the disk is unchanged.
before=${failures}
unpack_config "${work}/b.json" "${work}/b-keep-link.json" 4 '["/data","/vol/db"]'
unpack_cmdline=${v4_cmdline}
unpack_boot keep-link "${work}/b-keep-link.json" "${work}/b-layers.img" "" "" "${work}/a.img"
unpack_cmdline=${v2_cmdline}
expect_report '"v":4,"event":"exited","code":null,"signal":null,"reason":"error","message":"kept path 1 passes through a symbolic link"'
cmp -s "${case_dir}/disk.img" "${work}/a.img" || fail "the disk changed"
rm -f "${case_dir}/disk.img"
show_logs "${before}"

# U12. A version-4 unpack without keep still refuses a disk that is not
# empty, unchanged.
before=${failures}
unpack_config "${work}/b.json" "${work}/b-v4.json" 4
unpack_cmdline=${v4_cmdline}
unpack_boot not-empty-v4 "${work}/b-v4.json" "${work}/b-layers.img" "" "" "${work}/a.img"
unpack_cmdline=${v2_cmdline}
expect_report '"v":4,"event":"exited","code":null,"signal":null,"reason":"error","message":"the root disk is not empty"'
cmp -s "${case_dir}/disk.img" "${work}/a.img" || fail "the non-empty disk changed"
rm -f "${case_dir}/disk.img" "${work}/a.img" "${work}/b-layers.img"
show_logs "${before}"

# 1. The kernel feature checks pass and the process exits 0.
before=${failures}
# The process names the guest's clocksource first.
config=$(cat << 'JSON'
{"version":1,"argv":["/bin/sh","-c","echo clocksource=$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource); exec /bin/sh /usr/local/bin/features.sh"]}
JSON
)
boot features "${config}"
expect_started
passed=$(grep -a -c '^FEATURE [a-z0-9_]* PASS' "${case_dir}/hvc.log" || true)
[[ ${passed} == 50 ]] || fail "expected 50 passing feature checks, got ${passed}"
expect_absent hvc.log ' FAIL '
expect_report '"code":0,"signal":null,"reason":"exited"'
# What the process writes to ttyS0 arrives, as the init's report just did.
tr -d '\r' < "${case_dir}/serial.log" > "${case_dir}/serial.txt"
expect_line serial.txt 'ttyS0 from the process'
# The init keeps time from the KVM PTP clock where the host offers one
# (on TSC), else from the next hop; either way the boot goes on. On the
# tsc clocksource (a host with an invariant TSC, as in production) the
# kernel refuses PTP_SYS_OFFSET_PRECISE, so a synchronization there came
# from PTP_SYS_OFFSET's samples; case 1b takes that path on any runner.
clock_line=$(grep -a -o -E 'ghostrack-init: (clock synchronized \(ptp\)|no KVM PTP clock; keeping time from the next hop)' "${case_dir}/serial.log" | head -n 1 || true)
clocksource=$(tr -d '\r' < "${case_dir}/hvc.log" | sed -n 's/^clocksource=//p' | head -n 1)
[[ -n ${clocksource} ]] || fail "the process did not name the clocksource"
if [[ -n ${clock_line} ]]; then
    echo "boot.sh: clock: ${clock_line#ghostrack-init: }, clocksource ${clocksource}"
else
    fail "neither the PTP clock's synchronization nor its absence was logged"
fi
show_logs "${before}"

# 1a. Without kvmclock the kernel registers no KVM PTP clock, so the init
# asks the next hop over NTP. The process plays both next hops in the
# init's network namespace: gh.gw4 becomes an address of lo with an SNTP
# responder on it, then 169.254.169.42 becomes the machine's own, as on
# a router, so the init's next request goes to gh.gw4. Nothing answers on
# 169.254.169.42 itself: an answer proves the request went to gh.gw4.
before=${failures}
config=$(cat << 'JSON'
{"version":1,"argv":["/bin/sh","-c","ip addr add 10.115.0.1/32 dev lo && /usr/local/bin/ntp-responder 10.115.0.1 1 & sleep 1; ip addr add 169.254.169.42/32 dev lo; wait $!; echo responder=$?; sleep 1"]}
JSON
)
qemu_cpu=${default_cpu},-kvmclock
case_timeout=75
boot ntp "${config}"
case_timeout=30
qemu_cpu=${default_cpu}
expect_started
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt 'NTP answered'
expect_line console.txt 'responder=0'
tr -d '\r' < "${case_dir}/serial.log" > "${case_dir}/serial.txt"
no_ptp=$(grep -a -n -F -x 'ghostrack-init: no KVM PTP clock; keeping time from the next hop' "${case_dir}/serial.txt" | head -n 1 | cut -d: -f1)
synchronized=$(grep -a -n -F -x 'ghostrack-init: clock synchronized (ntp)' "${case_dir}/serial.txt" | head -n 1 | cut -d: -f1)
if [[ -z ${no_ptp} || -z ${synchronized} ]] || ((no_ptp > synchronized)); then
    fail "expected the missing PTP clock's line, then clock synchronized (ntp)"
fi
expect_absent serial.log 'clock synchronized (ptp)'
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"

# 1b. On the tsc clocksource, where a production guest keeps time, the
# kernel refuses PTP_SYS_OFFSET_PRECISE (the KVM PTP clock's
# cross-timestamp is kvm-clock's), so the init keeps time from
# PTP_SYS_OFFSET's samples. The command line makes tsc the clocksource
# from boot on any runner, invtsc or not. Where case 1 synchronized from
# the PTP clock, this one must too, with no error for the refusal.
before=${failures}
config=$(cat << 'JSON'
{"version":1,"argv":["/bin/sh","-c","echo clocksource=$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource); sleep 2"]}
JSON
)
boot ptp-tsc "${config}" "${default_cmdline} clocksource=tsc tsc=reliable"
expect_started
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt 'clocksource=tsc'
tr -d '\r' < "${case_dir}/serial.log" > "${case_dir}/serial.txt"
if [[ ${clock_line} == *'(ptp)' ]]; then
    expect_line serial.txt 'ghostrack-init: clock synchronized (ptp)'
else
    expect_line serial.txt 'ghostrack-init: no KVM PTP clock; keeping time from the next hop'
fi
expect_absent serial.log 'measuring the KVM PTP clock'
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"

# 2. Exit codes and signals; the run mode of a version-2 boot, whose
# reports say version 2.
before=${failures}
boot exit-3 '{"version":1,"argv":["/bin/sh","-c","exit 3"]}'
expect_report '{"v":1,"event":"exited","code":3,"signal":null,"reason":"exited"}'
show_logs "${before}"
before=${failures}
boot exit-3-v2 '{"version":2,"mode":"run","argv":["/bin/sh","-c","exit 3"]}' "${v2_cmdline}"
expect_started 2
expect_report '{"v":2,"event":"exited","code":3,"signal":null,"reason":"exited"}'
show_logs "${before}"

# 2a. The process is PID 1 of a PID namespace of its own, as under
# Docker: $$ is 1, /proc/1 is the process, it sees no other process
# (the glob is the shell's own, with no child running), and the kernel
# drops its own SIGKILL to itself, so it goes on to its exit code. A
# version-1 boot, so every interface version has it.
before=${failures}
config=$(cat << 'JSON'
{"version":1,"argv":["/bin/sh","-c","[ \"$$\" = 1 ] && echo PID_ONE; head -c 7 /proc/1/cmdline; echo; set -- /proc/[0-9]*; echo \"PROCS=$#\"; kill -9 $$; exit 7"]}
JSON
)
boot pid-one "${config}"
expect_started
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt PID_ONE
expect_line console.txt /bin/sh
expect_line console.txt PROCS=1
expect_report '{"v":1,"event":"exited","code":7,"signal":null,"reason":"exited"}'
show_logs "${before}"

# 3. The user, a working directory that is created, the environment; the
# value never reaches the serial console.
before=${failures}
secret=bar-5c1f0e7a
config=$(cat << 'JSON'
{"version":1,
 "argv":["/bin/sh","-c","id -u; id -g; pwd; echo \"FOO=$FOO\"; echo \"HOME=$HOME\""],
 "env":["FOO=bar-5c1f0e7a"],"user":"nobody","workdir":"/tmp/w"}
JSON
)
boot user "${config}"
expect_started
expect_line hvc.log 65534
expect_line hvc.log /tmp/w
expect_line hvc.log "FOO=${secret}"
expect_line hvc.log 'HOME=/'
expect_absent serial.log "${secret}"
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"

# 4. The host name, /etc/hosts and /etc/resolv.conf inside are ours, even
# written to; the disk's own /etc/hosts and its resolv.conf link, which
# dangles inside (a mount that followed it would have failed), are
# unchanged.
before=${failures}
boot identity '{"version":1,"argv":["/bin/sh","-c","hostname; cat /etc/hostname /etc/hosts /etc/resolv.conf; echo changed > /etc/resolv.conf; echo changed > /etc/hosts; ls /run/systemd 2>&1 || echo no-run-systemd"]}'
expect_line hvc.log case-host
expect_line hvc.log "$(printf '10.115.0.15\tcase-host')"
expect_line hvc.log "$(printf 'fd15:115::15\tcase-host')"
expect_line hvc.log 'nameserver 10.115.0.3'
expect_line hvc.log no-run-systemd
expect_report '"code":0,"signal":null,"reason":"exited"'
link=$(debugfs -R 'stat /etc/resolv.conf' "${case_dir}/disk.img" 2> /dev/null)
[[ ${link} == *"Type: symlink"* && ${link} == *"Fast link dest: \"${resolv_link}\""* ]] \
    || fail "the disk's /etc/resolv.conf is no longer its symbolic link"
[[ $(debugfs -R 'cat /etc/hosts' "${case_dir}/disk.img" 2> /dev/null) == "${disk_hosts}" ]] \
    || fail "the disk's /etc/hosts changed"
show_logs "${before}"

# 5. A config of another version, one with an unknown field, and another
# command-line version: an error report, no process, a power-off.
before=${failures}
boot config-v2 '{"version":2,"argv":["/bin/sh","-c","echo ran"]}'
expect_report '"reason":"error","message":"the config'"'"'s version is not one this init supports"'
expect_absent serial.log '"event":"started"'
expect_absent hvc.log ran
show_logs "${before}"
before=${failures}
boot config-unknown '{"version":1,"argv":["/bin/sh","-c","echo ran"],"surprise":true}'
expect_report "\"reason\":\"error\",\"message\":\"the config has an unknown field \`surprise\`\""
expect_absent serial.log '"event":"started"'
expect_absent hvc.log ran
show_logs "${before}"
before=${failures}
boot cmdline-v8 '{"version":1,"argv":["/bin/sh","-c","echo ran"]}' "console=ttyS0 quiet gh.v=8 gh.hostname=case-host ${network}"
expect_report '"reason":"error","message":"gh.v names an interface version this init does not support"'
expect_absent serial.log '"event":"started"'
show_logs "${before}"
before=${failures}
boot config-v1-on-v2 '{"version":1,"argv":["/bin/sh","-c","echo ran"]}' "${v2_cmdline}"
expect_report '{"v":2,"event":"exited","code":null,"signal":null,"reason":"error","message":"the config'"'"'s version is not the boot'"'"'s interface version (gh.v)"}'
expect_absent serial.log '"event":"started"'
expect_absent hvc.log ran
show_logs "${before}"

# 6. The process's output goes to hvc0, the init's own lines to the serial
# console.
before=${failures}
boot output '{"version":1,"argv":["/bin/sh","-c","echo to-stdout; echo to-stderr >&2"]}'
expect_line hvc.log to-stdout
expect_line hvc.log to-stderr
expect_absent serial.log to-stdout
expect_absent serial.log to-stderr
grep -a -q '^ghostrack-init: start [0-9]*' "${case_dir}/serial.log" || fail "no start line on the serial console"
expect_absent hvc.log ghostrack-init
expect_absent serial.log gigahost-init
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"

# The config under the platform's old fw_cfg name only is read; with both
# names, the new one's.
before=${failures}
config_entry=opt/gigahost/config
boot config-old-name '{"version":1,"argv":["/bin/sh","-c","echo from-the-old-name"]}'
config_entry=opt/ghostrack/config
expect_started
expect_line hvc.log from-the-old-name
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"
before=${failures}
printf '%s' '{"version":1,"argv":["/bin/sh","-c","echo from-the-old-name"]}' > "${work}/old-name.json"
extra_fw_cfg=(-fw_cfg "name=opt/gigahost/config,file=${work}/old-name.json")
boot config-both-names '{"version":1,"argv":["/bin/sh","-c","echo from-the-new-name"]}'
extra_fw_cfg=()
expect_line hvc.log from-the-new-name
expect_absent hvc.log from-the-old-name
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"

# Reopen all output aliases as root, as a configured user, and after a
# privilege drop. Every redirection must succeed before the next command.
output_probe_config() {
    python3 - "$1" "$2" << 'PYTHON'
import json, shlex, sys
identity, output = sys.argv[1:]
uid = 0 if identity == "root" else 65534
script = f"""set -eu
[ "$(id -u)" = {uid} ]
echo probe-inherited-stdout
echo probe-inherited-stderr >&2
for path in /dev/stdout /dev/stderr /proc/self/fd/1 /proc/self/fd/2 /dev/console; do
    echo "probe-write-$path" > "$path"
    echo "probe-append-$path" >> "$path"
done
"""
if output == "hvc":
    script += '[ "$(stat -c %a:%u:%g /dev/hvc0)" = 622:0:0 ]\n'
    script += '[ "$(stat -c %a:%u:%g /dev/ttyS0)" = 600:0:0 ]\n'
    device = "/dev/hvc0"
else:
    script += '[ ! -e /dev/hvc0 ]\n'
    script += '[ "$(stat -c %a:%u:%g /dev/console)" = 622:0:0 ]\n'
    device = "/dev/console"
if uid != 0:
    script += f'[ -w {device} ]\n[ ! -r {device} ]\n'
    if output == "hvc":
        script += '[ ! -w /dev/ttyS0 ]\n[ ! -r /dev/ttyS0 ]\n'
script += 'echo probe-complete\n'
if identity == "drop":
    script = "exec /bin/busybox su -s /bin/sh nobody -c " + shlex.quote(script)
config = {"version": 1, "argv": ["/bin/sh", "-c", script]}
if identity == "user":
    config["user"] = "nobody"
print(json.dumps(config))
PYTHON
}

expect_output_probe() {
    local output=$1 destination=hvc.log other=serial.log path
    if [[ ${output} == serial ]]; then
        destination=serial.log
        other=hvc.log
    fi
    for path in inherited-stdout inherited-stderr \
        write-/dev/stdout append-/dev/stdout write-/dev/stderr append-/dev/stderr \
        write-/proc/self/fd/1 append-/proc/self/fd/1 \
        write-/proc/self/fd/2 append-/proc/self/fd/2 \
        write-/dev/console append-/dev/console complete; do
        # The serial tty's cooked mode adds CR; normalize only that log.
        if [[ ${output} == serial ]]; then
            tr -d '\r' < "${case_dir}/serial.log" > "${case_dir}/serial-normalized.log"
            expect_line serial-normalized.log "probe-${path}"
        else
            expect_line "${destination}" "probe-${path}"
        fi
        expect_absent "${other}" "probe-${path}"
    done
    expect_report '"code":0,"signal":null,"reason":"exited"'
}

for output in hvc serial; do
    for identity in root user drop; do
        before=${failures}
        boot "output-${output}-${identity}" "$(output_probe_config "${identity}" "${output}")" "${default_cmdline}" "${output}"
        expect_output_probe "${output}"
        show_logs "${before}"
        if [[ ${identity} == user ]]; then
            # Reuse the disk, but start a fresh VM: devtmpfs permissions must
            # be set again rather than relying on the previous boot's state.
            before=${failures}
            qemu "${default_cmdline}" "${case_timeout}" "${case_dir}/disk.img" "" 256 "${output}"
            expect_output_probe "${output}"
            show_logs "${before}"
        fi
    done
done

# 7. The SSH keys replace root's authorized_keys, a symbolic link to
# /etc/shadow, instead of writing through it.
before=${failures}
boot authorized-keys '{"version":1,"argv":["/bin/true"],"authorized_keys":{"user":"root","keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK5w case-key"]}}'
expect_report '"code":0,"signal":null,"reason":"exited"'
[[ $(debugfs -R 'cat /etc/shadow' "${case_dir}/disk.img" 2> /dev/null) == "${disk_shadow}" ]] \
    || fail "the disk's /etc/shadow changed"
keys=$(debugfs -R 'stat /root/.ssh/authorized_keys' "${case_dir}/disk.img" 2> /dev/null)
[[ ${keys} == *"Type: regular"* && ${keys} == *"Mode:  0600"* ]] \
    || fail "authorized_keys is not a regular file of mode 0600: ${keys}"
[[ $(debugfs -R 'cat /root/.ssh/authorized_keys' "${case_dir}/disk.img" 2> /dev/null) == 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK5w case-key' ]] \
    || fail "authorized_keys does not hold the key"
show_logs "${before}"

# 8. The process starts with every signal at its default action and none
# blocked, as under a container runtime: a pipeline's writer dies of
# SIGPIPE quietly. (grep reads its own status: busybox's sh ignores
# SIGQUIT itself, as bash does, and gives its commands what it
# inherited.)
before=${failures}
boot signals '{"version":1,"argv":["/bin/sh","-c","grep -E \"^Sig(Ign|Blk):\" /proc/self/status; yes | head -n 1"]}'
expect_line hvc.log "$(printf 'SigBlk:\t0000000000000000')"
expect_line hvc.log "$(printf 'SigIgn:\t0000000000000000')"
expect_line hvc.log y
expect_absent hvc.log 'Broken pipe'
expect_report '"code":0,"signal":null,"reason":"exited"'
show_logs "${before}"

# 8a. The open-file limits are 1024 soft and 524288 hard, as under Docker
# and systemd, for root and for a user the process drops to (HAProxy's
# case: it raises the soft limit after the drop): the soft limit can be
# raised up to the hard one without privilege, and the raise leaves the
# hard limit as it was. (The shell's -S raises only the soft limit:
# busybox's `ulimit -n` alone sets both, and would lower the hard one.)
nofile_config() {
    cat << JSON
{"version":1,"user":"$1",
 "argv":["/bin/sh","-c","echo uid=\$(id -u); grep \"Max open files\" /proc/self/limits; ulimit -S -n 65536 && ulimit -S -n; grep \"Max open files\" /proc/self/limits"]}
JSON
}
for who in root nobody; do
    before=${failures}
    boot "nofile-${who}" "$(nofile_config "${who}")"
    expect_started
    if [[ ${who} == root ]]; then expect_line hvc.log uid=0; else expect_line hvc.log uid=65534; fi
    grep -a -q -E '^Max open files +1024 +524288 +files' "${case_dir}/hvc.log" \
        || fail "the open-file limits are not 1024/524288"
    expect_line hvc.log 65536
    grep -a -q -E '^Max open files +65536 +524288 +files' "${case_dir}/hvc.log" \
        || fail "after raising the soft limit the limits are not 65536/524288"
    expect_report '"code":0,"signal":null,"reason":"exited"'
    show_logs "${before}"
done

# 9. A kernel panic ends the machine at once (the panic resets it,
# -no-reboot ends QEMU on a reset), without an exited report. A reboot or
# a power-off by the process ends only its PID namespace: the kernel kills
# the process by SIGHUP or SIGINT, which the report carries.
before=${failures}
boot panic '{"version":1,"argv":["/bin/sh","-c","echo c > /proc/sysrq-trigger"]}'
grep -a -q 'Kernel panic - not syncing' "${case_dir}/serial.log" || fail "no kernel panic on the serial console"
expect_no_report
show_logs "${before}"
before=${failures}
boot reboot '{"version":1,"argv":["/bin/sh","-c","reboot -f"]}'
expect_report '{"v":1,"event":"exited","code":null,"signal":1,"reason":"exited"}'
show_logs "${before}"
before=${failures}
boot poweroff '{"version":1,"argv":["/bin/sh","-c","poweroff -f"]}'
expect_report '{"v":1,"event":"exited","code":null,"signal":2,"reason":"exited"}'
show_logs "${before}"

# 10a. A disk larger than its ext4 file system (a disk made or resized
# larger than the image's): the init grows the file system online to the
# disk's size before the process starts, which sees the space. A boot of
# a disk the file system already fills (every other case, and the grown
# disk again) changes nothing and logs nothing about it.
root_kib_config=$(cat << 'JSON'
{"version":1,"argv":["/bin/sh","-c","df -Pk / | awk 'NR == 2 { print \"ROOT_KIB=\" $2 }'"]}
JSON
)
# root_kib: the root's size in KiB as the process saw it, 0 for none.
root_kib() {
    local line
    line=$(tr -d '\r' < "${case_dir}/hvc.log" | grep -a -m 1 '^ROOT_KIB=[0-9]*$' || true)
    line=${line#ROOT_KIB=}
    echo "${line:-0}"
}
before=${failures}
new_case grow "${root_kib_config}"
cp --sparse=always "${work}/disk.img" "${case_dir}/disk.img"
truncate -s 1G "${case_dir}/disk.img"
qemu "${default_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_started
expect_report '"code":0,"signal":null,"reason":"exited"'
grep -a -q -E '^ghostrack-init: grew the root file system from [0-9]+ to [0-9]+ blocks' "${case_dir}/serial.log" \
    || fail "no line saying the root grew"
expect_absent serial.log 'growing the root file system failed'
grown_kib=$(root_kib)
(( grown_kib > 900000 )) || fail "the grown root has ${grown_kib} KiB, expected more than 900000"
mv "${case_dir}/disk.img" "${work}/grown.img"
show_logs "${before}"
before=${failures}
new_case grown-again "${root_kib_config}"
mv "${work}/grown.img" "${case_dir}/disk.img"
qemu "${default_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_report '"code":0,"signal":null,"reason":"exited"'
expect_absent serial.log 'grew the root file system'
expect_absent serial.log 'growing the root file system failed'
[[ $(root_kib) == "${grown_kib}" ]] || fail "the root has $(root_kib) KiB on its second boot, ${grown_kib} on its first"
rm -f "${case_dir}/disk.img"
show_logs "${before}"
before=${failures}
new_case no-grow "${root_kib_config}"
cp --sparse=always "${work}/disk.img" "${case_dir}/disk.img"
qemu "${default_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_report '"code":0,"signal":null,"reason":"exited"'
expect_absent serial.log 'grew the root file system'
expect_absent serial.log 'growing the root file system failed'
kib=$(root_kib)
(( kib > 200000 && kib < 270000 )) || fail "the root of a 256 MiB disk has ${kib} KiB"
show_logs "${before}"
before=${failures}
new_case grow-refused "${root_kib_config}"
cp --sparse=always "${work}/disk.img" "${case_dir}/disk.img"
debugfs -w -R 'ssv state 3' "${case_dir}/disk.img" > /dev/null 2>&1
truncate -s 1G "${case_dir}/disk.img"
qemu "${default_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_started
expect_report '"code":0,"signal":null,"reason":"exited"'
grep -a -q 'growing the root file system failed: ' "${case_dir}/serial.log" \
    || fail "no line saying the growth failed"
expect_absent serial.log 'grew the root file system'
show_logs "${before}"

# 10. Version 3 without init_system is version 2's run mode; init_system
# gives the image's init container=ghostrack and is refused on a version-2
# boot and with a user other than root.
before=${failures}
boot exit-3-v3 '{"version":3,"argv":["/bin/sh","-c","exit 3"]}' "${v3_cmdline}"
expect_started 3
expect_report '{"v":3,"event":"exited","code":3,"signal":null,"reason":"exited"}'
show_logs "${before}"
before=${failures}
boot init-system-env '{"version":3,"argv":["/bin/sh","-c","env"],"init_system":true}' "${v3_cmdline}"
expect_started 3
expect_line hvc.log container=ghostrack
expect_report '"v":3,"event":"exited","code":0'
show_logs "${before}"
before=${failures}
boot init-system-v2 '{"version":2,"argv":["/sbin/init"],"init_system":true}' "${v2_cmdline}"
expect_report "\"reason\":\"error\",\"message\":\"the config has an unknown field \`init_system\`\""
expect_absent serial.log '"event":"started"'
show_logs "${before}"
before=${failures}
boot init-system-nobody '{"version":3,"argv":["/sbin/init"],"init_system":true,"user":"nobody"}' "${v3_cmdline}"
expect_report "\"reason\":\"error\",\"message\":\"config field \`user\` is not root, which \`init_system\` requires\""
expect_absent serial.log '"event":"started"'
show_logs "${before}"

# 11. The image's /run is the process's (seeded into the tmpfs, owners
# and modes kept, writable, the disk's own unchanged), and version 5's
# volumes: the missing /data/vol is made (root, 0755), the existing
# /run/app left alone. volumes in a version-4 config is refused.
before=${failures}
config=$(cat << 'JSON'
{"version":5,"user":"nobody","volumes":["/data/vol","/run/app"],
 "argv":["/bin/sh","-c","stat -c 'RUN_APP=%u:%g:%a' /run/app; stat -c 'SEED=%u:%a' /run/app/seed; cat /run/app/seed; echo; echo new > /run/app/new && cat /run/app/new; stat -c 'VOL=%u:%g:%a' /data/vol; test -f /run/ghostrack/hosts && echo OURS"]}
JSON
)
boot run-and-volumes "${config}" "${v5_cmdline}"
expect_started 5
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt RUN_APP=65534:65534:750
expect_line console.txt SEED=65534:640
expect_line console.txt from-the-image
expect_line console.txt new
expect_line console.txt VOL=0:0:755
expect_line console.txt OURS
grep -a -q 'ghostrack-init: made 1 missing volume path(s)' "${case_dir}/serial.log" \
    || fail "no line saying the volume path was made"
expect_absent serial.log "copying the image's /run stopped"
expect_report '{"v":5,"event":"exited","code":0,"signal":null,"reason":"exited"}'
debugfs -R 'stat /run/app/new' "${case_dir}/disk.img" 2>&1 | grep -q 'File not found' \
    || fail "the process wrote the disk's /run"
show_logs "${before}"
before=${failures}
boot volumes-v4 '{"version":4,"argv":["/bin/sh","-c","echo ran"],"volumes":["/data/vol"]}' "${v4_cmdline}"
expect_report "\"v\":4,\"event\":\"exited\",\"code\":null,\"signal\":null,\"reason\":\"error\",\"message\":\"the config has an unknown field \`volumes\`\""
expect_absent serial.log '"event":"started"'
expect_absent hvc.log ran
show_logs "${before}"

# Version 7's bootstrap secret lives only on the tmpfs. Check its exact
# bytes by digest so the image never gets the secret through argv.
identity=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
identity_digest=$(printf '%s\n' "${identity}" | sha256sum | cut -d' ' -f1)
identity_config=$(cat <<JSON
{"version":7,"instance_identity":"${identity}","argv":["/bin/sh","-ec",
"f=/run/ghostrack/identity; test \"\$(stat -c %u:%g:%a \"\$f\")\" = 0:0:600; echo '${identity_digest}  /run/ghostrack/identity' | sha256sum -c >/dev/null"]}
JSON
)
boot instance-identity "${identity_config}" "${v7_cmdline}"
expect_started 7
expect_report '{"v":7,"event":"exited","code":0,"signal":null,"reason":"exited"}'
if grep -aFq "${identity}" "${case_dir}/disk.img" "${case_dir}/serial.log" "${case_dir}/hvc.log"; then
    fail "bootstrap secret persisted on disk or appeared on a console"
fi
[[ $(debugfs -R 'cat /run/ghostrack/identity' "${case_dir}/disk.img" 2>/dev/null) == from-the-image ]] \
    || fail "the image's identity placeholder changed"

# Both copies must exist and refuse a read by an ordinary image user.
config=$(cat <<JSON
{"version":7,"user":"65534:65534","instance_identity":"${identity}","argv":["/bin/sh","-ec",
"for f in /run/ghostrack/identity /sys/firmware/qemu_fw_cfg/by_name/opt/ghostrack/config/raw; do test -f \"\$f\"; if cat \"\$f\" >/dev/null 2>&1; then exit 1; fi; done"]}
JSON
)
boot identity-user "${config}" "${v7_cmdline}"
expect_started 7
expect_report '{"v":7,"event":"exited","code":0,"signal":null,"reason":"exited"}'
for version in 6 7; do
    config="{\"version\":${version},\"argv\":[\"/bin/sh\",\"-ec\",\"test ! -e /run/ghostrack/identity\"]}"
    boot "identity-absent-v${version}" "${config}" "${v7_cmdline/gh.v=7/gh.v=${version}}"
    expect_started "${version}"
    expect_report "\"v\":${version},\"event\":\"exited\",\"code\":0,\"signal\":null,\"reason\":\"exited\""
done

# state_disk_args NAME FILE SERIAL: QEMU's arguments for FILE as a
# virtio-blk disk with the virtio serial SERIAL, as the host sets libvirt's
# <serial>.
state_disk_args() {
    printf '%s\n' -drive "file=$2,format=raw,if=none,id=$1" -device "virtio-blk-pci,drive=$1,serial=$3"
}

# A disk image with /run pointing elsewhere. Retain the original image
# directory under /image-run when changing the directory entry.
linked_run_disk() {
    cp --sparse=always "${work}/disk.img" "${case_dir}/disk.img"
    debugfs -w -f - "${case_dir}/disk.img" >/dev/null 2>&1 <<DEBUGFS
link /run /image-run
unlink /run
symlink /run $1
DEBUGFS
}

# Ordinary symlinks work. The namespace's fresh procfs, however, covers
# the tmpfs if the image pointed /run into the old procfs.
new_case identity-linked-run "${identity_config}"
linked_run_disk /data
qemu "${v7_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_started 7
expect_report '"v":7,"event":"exited","code":0,"signal":null,"reason":"exited"'
new_case identity-hidden-by-proc "${identity_config}"
linked_run_disk /proc/fs
qemu "${v7_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
expect_absent serial.log '"event":"started"'
expect_report '"reason":"error","message":"checking /run/ghostrack/identity in the payload namespace failed:'

# A volume could create an entry at the omitted bootstrap path later in
# setup, even if it was absent when the init installed its runtime files.
boot identity-absent-volume '{"version":7,"volumes":["/run/ghostrack/identity"],"argv":["/bin/true"]}' "${v7_cmdline}"
expect_absent serial.log '"event":"started"'
expect_report '"reason":"error","message":"checking /run/ghostrack/identity in the payload namespace failed:'

# A state disk shadowing the tmpfs can carry its own bootstrap file.
# Version 7 must fail before writing anything in that directory, whether
# the secret was supplied or omitted. Version 6 keeps its former view.
for variant in supplied omitted legacy; do
    version=7
    field=
    argv='["/bin/true"]'
    case ${variant} in
        supplied) field='"instance_identity":"'${identity}'",' ;;
        legacy)
            version=6
            argv='["/bin/sh","-ec","grep -qx from-state /run/ghostrack/identity"]'
            ;;
    esac
    config='{"version":'${version}','${field}'"disks":[{"serial":"state-1","path":"/data"}],"argv":'${argv}'}'
    new_case "identity-shadowed-${variant}" "${config}"
    linked_run_disk /data
    mkdir -p "${case_dir}/state/ghostrack"
    printf %s from-state > "${case_dir}/state/ghostrack/identity"
    mkfs.ext4 -q -F -d "${case_dir}/state" -E root_owner=0:0 "${case_dir}/state.img" 64M >/dev/null
    mapfile -t qemu_extra < <(state_disk_args state0 "${case_dir}/state.img" state-1)
    qemu "${v7_cmdline/gh.v=7/gh.v=${version}}" "${case_timeout}" "${case_dir}/disk.img"
    qemu_extra=()
    if [[ ${version} == 7 ]]; then
        expect_absent serial.log '"event":"started"'
        expect_report '"reason":"error","message":"checking /run/ghostrack/identity failed: its runtime directory is hidden"'
        [[ $(debugfs_ls "${case_dir}/state.img" /ghostrack) == identity ]] \
            || fail "init wrote runtime files to the state disk"
    else
        expect_started 6
        expect_report '"v":6,"event":"exited","code":0,"signal":null,"reason":"exited"'
    fi
    [[ $(debugfs -R 'cat /ghostrack/identity' "${case_dir}/state.img" 2>/dev/null) == from-state ]] \
        || fail "the state disk's identity file changed"
    if grep -aFq "${identity}" "${case_dir}/state.img" "${case_dir}/disk.img"; then
        fail "bootstrap secret persisted on disk"
    fi
done

# 12. Version 6's state disk: found by its serial, mounted at /state
# (nodev, nosuid, noatime) and grown with its disk; its directory app is
# bound over /etc/apk, filled from the image's /etc/apk when made on the
# first boot only. What the process writes there is on the state disk at
# the next boot; the root disk's own /etc/apk is never written.
state_config=$(cat << 'JSON'
{"version":6,"disks":[{"serial":"state-1","path":"/state","binds":[{"source":"app","path":"/etc/apk"}]}],
 "argv":["/bin/sh","-c","grep ' /state ext4 ' /proc/mounts | grep -q 'nosuid,nodev,noatime' && echo STATE_MOUNTED; df -Pk /state | awk 'NR == 2 { print \"STATE_KIB=\" $2 }'; cat /etc/apk/mine 2>/dev/null || echo NO_MINE; test -e /etc/apk/world && echo HAS_WORLD; rm -f /etc/apk/world; echo persisted > /etc/apk/mine"]}
JSON
)
before=${failures}
new_case state-first "${state_config}"
cp --sparse=always "${work}/disk.img" "${case_dir}/disk.img"
mkfs.ext4 -q -F -L state -E root_owner=0:0 "${case_dir}/state.img" 64M > /dev/null
truncate -s 128M "${case_dir}/state.img"
mapfile -t qemu_extra < <(state_disk_args state0 "${case_dir}/state.img" state-1)
qemu "${v6_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
qemu_extra=()
expect_started 6
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt STATE_MOUNTED
expect_line console.txt NO_MINE
expect_line console.txt HAS_WORLD
state_kib=$(grep -a -m 1 '^STATE_KIB=[0-9]*$' "${case_dir}/console.txt" | sed 's/^STATE_KIB=//' || true)
(( ${state_kib:-0} > 100000 )) || fail "the grown state disk has ${state_kib:-0} KiB, expected more than 100000"
grep -a -q -E "^ghostrack-init: grew state disk 0's file system from [0-9]+ to [0-9]+ blocks" "${case_dir}/serial.log" \
    || fail "no line saying the state disk grew"
grep -a -q -E "^ghostrack-init: state disk 0 bind 0: copied [1-9][0-9]* entries of the image's path" "${case_dir}/serial.log" \
    || fail "no line saying the bind's source was filled"
expect_report '{"v":6,"event":"exited","code":0,"signal":null,"reason":"exited"}'
[[ $(debugfs -R 'cat /app/mine' "${case_dir}/state.img" 2> /dev/null) == persisted ]] \
    || fail "the state disk lacks /app/mine"
debugfs -R 'stat /app/world' "${case_dir}/state.img" 2>&1 | grep -q 'File not found' \
    || fail "the process's removal of /etc/apk/world is not on the state disk"
debugfs -R 'stat /etc/apk/world' "${case_dir}/disk.img" 2>&1 | grep -q 'Type: regular' \
    || fail "the root disk's own /etc/apk/world is gone"
debugfs -R 'stat /etc/apk/mine' "${case_dir}/disk.img" 2>&1 | grep -q 'File not found' \
    || fail "the process wrote the root disk's /etc/apk"
show_logs "${before}"
before=${failures}
first_dir=${case_dir}
new_case state-second "${state_config}"
mv "${first_dir}/disk.img" "${first_dir}/state.img" "${case_dir}/"
mapfile -t qemu_extra < <(state_disk_args state0 "${case_dir}/state.img" state-1)
qemu "${v6_cmdline}" "${case_timeout}" "${case_dir}/disk.img"
qemu_extra=()
expect_started 6
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_line console.txt STATE_MOUNTED
expect_line console.txt persisted
expect_absent console.txt HAS_WORLD
expect_absent serial.log 'grew state disk'
expect_absent serial.log 'bind 0: copied'
expect_report '{"v":6,"event":"exited","code":0,"signal":null,"reason":"exited"}'
rm -f "${case_dir}/disk.img" "${case_dir}/state.img"
show_logs "${before}"

# 13. A state disk that is not there: an error naming the disk by its
# index, the process never run; disks in a version-5 config is an
# unknown field.
before=${failures}
boot state-missing '{"version":6,"disks":[{"serial":"absent","path":"/state"}],"argv":["/bin/sh","-c","echo ran"]}' "${v6_cmdline}"
expect_report "{\"v\":6,\"event\":\"exited\",\"code\":null,\"signal\":null,\"reason\":\"error\",\"message\":\"config field \`disks\` entry 0: no disk with its serial appeared within 5 s\"}"
expect_absent serial.log '"event":"started"'
expect_absent hvc.log ran
show_logs "${before}"
before=${failures}
boot disks-v5 '{"version":5,"disks":[],"argv":["/bin/sh","-c","echo ran"]}' "${v5_cmdline}"
expect_report "\"v\":5,\"event\":\"exited\",\"code\":null,\"signal\":null,\"reason\":\"error\",\"message\":\"the config has an unknown field \`disks\`\""
expect_absent serial.log '"event":"started"'
expect_absent hvc.log ran
show_logs "${before}"

# 14. Version 3's init_system: an image's own init system (systemd on
# Debian, busybox init running OpenRC on Alpine) boots as PID 1 of its own
# namespaces, its checks pass (tests/init-systems/init-features.sh), and it
# powers the container off from inside, which the report says; a second
# boot reboots from inside, which the report says too. The image is
# unpacked by a version-3 unpack boot.
init_systems=${repo}/tests/init-systems
# init_system_disk NAME CONTAINERFILE: builds the image and unpacks it
# onto ${work}/NAME.img.
init_system_disk() {
    local name=$1 containerfile=$2 tag layers before=${failures}
    tag=$(cat "${init_systems}/${containerfile}" "${init_systems}"/init-features.* | sha256sum | cut -c1-64)
    local image=localhost/kernel-linux-${name}:${tag}
    if ! podman image exists "${image}"; then
        echo "boot.sh: building ${image}"
        podman build -q -t "${image}" -f "${init_systems}/${containerfile}" "${init_systems}" > /dev/null
    fi
    podman save -q --format oci-dir -o "${work}/${name}-oci" "${image}"
    layers=$(python3 - "${work}/${name}-oci" << 'PYTHON'
import json, sys
oci = sys.argv[1]
def blob(digest):
    return f"{oci}/blobs/{digest.replace(':', '/')}"
index = json.load(open(f"{oci}/index.json"))
manifest = json.load(open(blob(index["manifests"][0]["digest"])))
for layer in manifest["layers"]:
    print(f"{blob(layer['digest'])}:{layer['mediaType']}")
PYTHON
    )
    local image_layers=()
    mapfile -t image_layers <<< "${layers}"
    layers_disk "${work}/${name}-layers.img" "${work}/${name}-unpack.json" "${image_layers[@]}"
    sed -i 's/^{"version": 2,/{"version": 3,/' "${work}/${name}-unpack.json"
    rm -rf "${work}/${name}-oci"
    unpack_cmdline=${v3_cmdline}
    unpack_boot "${name}-unpack" "${work}/${name}-unpack.json" "${work}/${name}-layers.img" 1024
    unpack_cmdline=${v2_cmdline}
    expect_report '{"v":3,"event":"exited","code":0,"signal":null,"reason":"unpacked"}'
    mv "${case_dir}/disk.img" "${work}/${name}.img"
    rm -f "${work}/${name}-layers.img"
    show_logs "${before}"
}

# init_system_boot NAME DISK CONFIG HOSTNAME: boots a copy of DISK with
# CONFIG on a version-3 command line; the console's text, without the
# carriage returns the image's init may set its terminal to add, lands in
# $case_dir/console.txt.
init_system_boot() {
    new_case "$1" "$3"
    cp --sparse=always "$2" "${case_dir}/disk.img"
    qemu "${v3_cmdline/gh.hostname=case-host/gh.hostname=$4}" "${init_system_timeout}" "${case_dir}/disk.img"
    tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
}

# expect_init_features COUNT: COUNT passing checks and no failing one.
# An image's init that never ran the checks prints no INFO line, which
# must not end the script before the case's logs are shown.
expect_init_features() {
    local passed
    passed=$(grep -a -c '^FEATURE [a-z0-9_]* PASS$' "${case_dir}/console.txt" || true)
    [[ ${passed} == "$1" ]] || fail "expected $1 passing init-system checks, got ${passed}"
    expect_absent console.txt ' FAIL'
    grep -a '^INFO ' "${case_dir}/console.txt" | sed 's/^/  /' || true
}

# init_system_cases NAME CONTAINERFILE STOP_SIGNAL CHECKS
init_system_cases() {
    local name=$1 before
    init_system_disk "${name}" "$2"
    local config='{"version":3,"argv":["/sbin/init"],"init_system":true,"stop_signal":'"$3"'}'
    before=${failures}
    init_system_boot "${name}-poweroff" "${work}/${name}.img" "${config}" poweroff-host
    expect_started 3
    expect_init_features "$4"
    expect_line console.txt 'INFO action poweroff'
    expect_report '{"v":3,"event":"exited","code":null,"signal":2,"reason":"poweroff"}'
    show_logs "${before}"
    before=${failures}
    init_system_boot "${name}-reboot" "${work}/${name}.img" "${config}" reboot-host
    expect_started 3
    expect_init_features "$4"
    expect_line console.txt 'INFO action reboot'
    expect_report '{"v":3,"event":"exited","code":null,"signal":1,"reason":"reboot"}'
    show_logs "${before}"
}

# systemd stops on SIGRTMIN+3 (37 with glibc), busybox init powers off on
# SIGUSR2 (12).
init_system_cases systemd Containerfile.debian 37 13

# 15. systemd on version 6, as a router runs: two NICs and a state disk.
# The disk is mounted at /srv/state and its lib bound over
# /var/lib/init-features before systemd starts; the boot's unit writes
# there (so the bind is its), eth1 is there and unconfigured; the three
# checks of it pass with the thirteen.
before=${failures}
new_case systemd-state '{"version":6,"argv":["/sbin/init"],"init_system":true,"stop_signal":37,"disks":[{"serial":"sd-state","path":"/srv/state","binds":[{"source":"lib","path":"/var/lib/init-features"}]}]}'
cp --sparse=always "${work}/systemd.img" "${case_dir}/disk.img"
mkfs.ext4 -q -F -L state -E root_owner=0:0 "${case_dir}/state.img" 64M > /dev/null
mapfile -t qemu_extra < <(state_disk_args state0 "${case_dir}/state.img" sd-state)
qemu_extra+=(-netdev "user,id=net1,restrict=on,net=10.116.0.0/24" -device "virtio-net-pci,netdev=net1")
qemu "${v6_cmdline/gh.hostname=case-host/gh.hostname=state-host}" "${init_system_timeout}" "${case_dir}/disk.img"
qemu_extra=()
tr -d '\r' < "${case_dir}/hvc.log" > "${case_dir}/console.txt"
expect_started 6
expect_init_features 16
expect_line console.txt 'INFO action poweroff'
expect_report '{"v":6,"event":"exited","code":null,"signal":2,"reason":"poweroff"}'
[[ $(debugfs -R 'cat /lib/from-a-unit' "${case_dir}/state.img" 2> /dev/null) == from-a-unit ]] \
    || fail "the state disk lacks what the unit wrote"
rm -f "${case_dir}/disk.img" "${case_dir}/state.img" "${work}/systemd.img"
show_logs "${before}"

init_system_cases openrc Containerfile.alpine 12 12
rm -f "${work}/openrc.img"

if [[ ${failures} != 0 ]]; then
    echo "boot.sh: ${failures} check(s) failed"
    exit 1
fi
echo "boot.sh: all cases passed"
