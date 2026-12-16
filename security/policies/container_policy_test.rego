package release_shield_container_test
import rego.v1
import data.release_shield_container as policy

good := {"HostConfig": {"Privileged": false, "ReadonlyRootfs": true, "CapDrop": ["ALL"], "CapAdd": null, "SecurityOpt": ["no-new-privileges:true"]}, "Config": {"User": "10001:10001"}, "Mounts": []}

test_safe if policy.allow with input as good
test_privileged if not policy.allow with input as good with input.HostConfig.Privileged as true
test_capdrop if not policy.allow with input as good with input.HostConfig.CapDrop as null
test_capadd if not policy.allow with input as good with input.HostConfig.CapAdd as ["NET_ADMIN"]
test_nnp if not policy.allow with input as good with input.HostConfig.SecurityOpt as null
test_readonly if not policy.allow with input as good with input.HostConfig.ReadonlyRootfs as false
test_root if not policy.allow with input as good with input.Config.User as "0:0"
test_root_group if not policy.allow with input as good with input.Config.User as "10001:0"
test_socket if not policy.allow with input as good with input.Mounts as [{"Source": "/var/run/docker.sock", "Destination": "/socket"}]
test_missing if not policy.allow with input as {}
test_insecure_four if {
    result := policy.decision with input as good with input.HostConfig.CapDrop as null with input.HostConfig.SecurityOpt as null with input.HostConfig.ReadonlyRootfs as false with input.Config.User as "0:0"
    result.allow == false
    count(result.violations) == 4
}
