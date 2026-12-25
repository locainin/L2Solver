#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --case-buffer-only ]]; then
    test_binary=
    case_buffer_test_binary=${2:?pass the compiled case-buffer test executable}
    results_root=${3:?pass an existing directory for temporary mountpoints}
    checkpoint_test_binary=
    generation_test_binary=
else
    test_binary=${1:?pass the compiled publish integration-test executable}
    results_root=${2:?pass an existing directory for temporary mountpoints}
    checkpoint_test_binary=${3:-}
    generation_test_binary=${4:-}
    case_buffer_test_binary=${5:-}
fi

# The child uses this identity to confirm it is in a different mount namespace
export L2_TEST_PARENT_MOUNT_NAMESPACE
L2_TEST_PARENT_MOUNT_NAMESPACE=$(readlink /proc/self/ns/mnt)

run_in_namespace() {
    local binary=$1
    local root=$2
    local checkpoint_binary=$3
    local generation_binary=$4
    local case_buffer_binary=$5
    local full_test='' readonly_test='' checkpoint_test='' generation_test='' case_buffer_test=''

    # Resolve each test by its unique suffix so both standalone and consolidated
    # test binaries (workbench / cli_integration / workbench_integration) work seamlessly
    resolve_test() {
        local binary_path=$1
        local suffix=$2
        local match
        local -a matches=()
        while IFS= read -r match; do
            matches+=("${match%: test}")
        done < <("$binary_path" --list | grep -E -- "(^|::)${suffix}: test$" || true)
        if [[ ${#matches[@]} -ne 1 ]]; then
            printf 'required unique test not found (%d matches): %s\n' "${#matches[@]}" "$suffix" >&2
            return 1
        fi
        printf '%s\n' "${matches[0]}"
    }

    if [[ -n "$binary" ]]; then
        full_test=$(resolve_test "$binary" 'faults::real_full_filesystem_preserves_the_existing_directory')
        readonly_test=$(resolve_test "$binary" 'faults::real_read_only_filesystem_preserves_the_existing_directory')
    fi
    if [[ -n "$checkpoint_binary" ]]; then
        checkpoint_test=$(resolve_test "$checkpoint_binary" \
            'recovery_job::cache::tests::real_full_filesystem_preserves_prior_checkpoint_and_respects_strict_mode')
    fi
    if [[ -n "$generation_binary" ]]; then
        generation_test=$(resolve_test "$generation_binary" \
            'cache::execution::real_full_filesystem_preserves_the_committed_execution_generation')
    fi
    if [[ -n "$case_buffer_binary" ]]; then
        case_buffer_test=$(resolve_test "$case_buffer_binary" \
            'export::processing::case_buffer::tests::qualification::faults::real_full_tmpfs_spill_preserves_previous_output_and_cleans_private_files')
    fi

    l2_fault_area=$(mktemp -d "$root/l2-publish-faults.XXXXXXXX")
    l2_fault_full_mount="$l2_fault_area/full"
    l2_fault_readonly_mount="$l2_fault_area/read-only"
    l2_fault_proc_mount="$l2_fault_area/proc"
    cleanup() {
        while mountpoint -q -- "$l2_fault_readonly_mount"; do
            umount -- "$l2_fault_readonly_mount"
        done
        if mountpoint -q -- "$l2_fault_full_mount"; then
            umount -- "$l2_fault_full_mount"
        fi
        if mountpoint -q -- "$l2_fault_proc_mount"; then
            umount -- "$l2_fault_proc_mount"
        fi
        if [[ -d "$l2_fault_readonly_mount" ]]; then
            rmdir -- "$l2_fault_readonly_mount"
        fi
        if [[ -d "$l2_fault_full_mount" ]]; then
            rmdir -- "$l2_fault_full_mount"
        fi
        if [[ -d "$l2_fault_proc_mount" ]]; then
            rmdir -- "$l2_fault_proc_mount"
        fi
        if mountpoint -q -- "$l2_fault_area"; then
            umount -- "$l2_fault_area"
        fi
        rmdir -- "$l2_fault_area"
    }
    trap cleanup EXIT

    # Propagation changes and mounts stay inside this unprivileged namespace
    mount --make-rprivate /
    # The child must be able to identify its filesystem root in mountinfo
    mount --bind "$l2_fault_area" "$l2_fault_area"
    mkdir -- "$l2_fault_full_mount" "$l2_fault_proc_mount"
    # The publisher needs proc-fd paths inside the private root used by the test child
    mount --bind /proc "$l2_fault_proc_mount"
    mount -t tmpfs -o size=1m,mode=0700 tmpfs "$l2_fault_full_mount"
    if [[ -n "$binary" ]]; then
        L2_TEST_ENOSPC_ROOT="$l2_fault_full_mount" "$binary" \
            --exact "$full_test" --nocapture
    fi
    if [[ -n "$checkpoint_binary" ]]; then
        L2_TEST_ENOSPC_ROOT="$l2_fault_full_mount" "$checkpoint_binary" \
            --exact "$checkpoint_test" --nocapture
    fi
    if [[ -n "$generation_binary" ]]; then
        L2_TEST_ENOSPC_ROOT="$l2_fault_full_mount" "$generation_binary" \
            --exact "$generation_test" --nocapture
    fi
    if [[ -n "$case_buffer_binary" ]]; then
        L2_TEST_ENOSPC_ROOT="$l2_fault_full_mount" L2_TEST_ENOSPC_INNER=1 \
            "$case_buffer_binary" --exact "$case_buffer_test" --nocapture
    fi

    if [[ -n "$binary" ]]; then
        mkdir -- "$l2_fault_readonly_mount"
        mount -t tmpfs -o size=1m,mode=0700,uid=0,gid=0 tmpfs "$l2_fault_readonly_mount"
        mkdir -- "$l2_fault_readonly_mount/bundle"
        printf '%s' 'previous output' > "$l2_fault_readonly_mount/bundle/payload"
        mount --bind "$l2_fault_readonly_mount" "$l2_fault_readonly_mount"
        mount -o remount,bind,ro "$l2_fault_readonly_mount"
        L2_TEST_EROFS_ROOT="$l2_fault_readonly_mount" "$binary" \
            --exact "$readonly_test" --nocapture
    fi
    cleanup
    trap - EXIT
}

export -f run_in_namespace
unshare --user --map-root-user --mount --pid --mount-proc --fork --kill-child=KILL -- \
    bash -c 'set -euo pipefail; run_in_namespace "$@"' run_in_namespace \
    "$test_binary" "$results_root" "$checkpoint_test_binary" "$generation_test_binary" \
    "$case_buffer_test_binary"
