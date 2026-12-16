package release_shield_container
import rego.v1

default allow := false
allow if count(deny) == 0

nullable_array(value) if value == null
nullable_array(value) if is_array(value)

valid if {
    is_object(input.HostConfig)
    is_object(input.Config)
    is_boolean(input.HostConfig.Privileged)
    is_boolean(input.HostConfig.ReadonlyRootfs)
    is_string(input.Config.User)
    is_array(input.Mounts)
    every key in ["CapDrop", "CapAdd", "SecurityOpt"] {
        value := input.HostConfig[key]
        nullable_array(value)
    }
}

deny contains "OPA-014: Missing or invalid container configuration" if not valid

deny contains "OPA-008: Privileged mode is forbidden" if input.HostConfig.Privileged == true

caps_safe if {
    "ALL" in input.HostConfig.CapDrop
    object.get(input.HostConfig, "CapAdd", null) in [null, []]
}
deny contains "OPA-009: Drop ALL capabilities and do not add any" if not caps_safe

nnp if "no-new-privileges:true" in input.HostConfig.SecurityOpt
nnp if "no-new-privileges" in input.HostConfig.SecurityOpt
deny contains "OPA-012: no-new-privileges is required" if not nnp

deny contains "OPA-013: Docker socket mount is forbidden" if {
    some mount in input.Mounts
    some path in [mount.Source, mount.Destination]
    endswith(path, "/docker.sock")
}

deny contains "OPA-015: Read-only root filesystem is required" if input.HostConfig.ReadonlyRootfs != true

user_safe if regex.match(`^[1-9][0-9]*:[1-9][0-9]*$`, input.Config.User)
deny contains "OPA-016: Explicit nonzero numeric UID and GID required" if not user_safe

decision := {"allow": allow, "violations": sort(deny)}
