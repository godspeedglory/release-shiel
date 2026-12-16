# Тесты политик RELEASE SHIELD.
# Запуск:  security/policies/check_policy.sh --test
#     или:  opa test security/policies -v
#
# Отдельный пакет, чтобы тесты не попадали в набор правил вердикта.

package release_shield_test

import rego.v1

good_input := {
	"image": {"ref": "registry.local/app:1.0.0", "tag": "1.0.0", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	"dockerfile": {
		"present": true,
		"user": "10001:10001",
		"base_image": "python:3.11-slim-bookworm",
		"healthcheck": true,
	},
	"trivy": {"available": true, "critical": 0, "high": 0, "total": 3},
	"sbom": {"available": true, "components": 7},
}

test_good_release_is_allowed if {
	result := data.release_shield with input as good_input
	result.allow == true
	count(result.violations) == 0
}

test_root_user_blocks_release if {
	input_root := object.union(good_input, {"dockerfile": object.union(good_input.dockerfile, {"user": "root"})})
	result := data.release_shield with input as input_root
	result.allow == false
	some violation in result.violations
	violation.code == "OPA-001"
}

test_missing_user_means_root if {
	input_empty := object.union(good_input, {"dockerfile": object.union(good_input.dockerfile, {"user": ""})})
	result := data.release_shield with input as input_empty
	result.allow == false
	some violation in result.violations
	violation.code == "OPA-001"
}

test_numeric_uid_is_allowed if {
	input_uid := object.union(good_input, {"dockerfile": object.union(good_input.dockerfile, {"user": "10001"})})
	result := data.release_shield with input as input_uid
	result.allow == true
}

test_latest_tag_blocks_release if {
	input_latest := object.union(good_input, {"image": {"ref": "app:latest", "tag": "latest", "digest": ""}})
	result := data.release_shield with input as input_latest
	result.allow == false
	some violation in result.violations
	violation.code == "OPA-002"
}

test_critical_vulnerabilities_block_release if {
	input_critical := object.union(good_input, {"trivy": {"available": true, "critical": 2, "high": 0, "total": 2}})
	result := data.release_shield with input as input_critical
	result.allow == false
	some violation in result.violations
	violation.code == "OPA-003"
}

test_high_vulnerabilities_block_release if {
	input_high := object.union(good_input, {"trivy": {"available": true, "critical": 0, "high": 3, "total": 3}})
	result := data.release_shield with input as input_high
	result.allow == false
	some violation in result.violations
	violation.code == "OPA-004"
}

test_missing_trivy_report_does_not_block if {
	input_no_trivy := object.union(good_input, {"trivy": {"available": false, "critical": 0, "high": 0, "total": 0}})
	result := data.release_shield with input as input_no_trivy
	result.allow == true
}

test_eol_base_warns_and_allowlist_blocks if {
	input_eol := object.union(good_input, {"dockerfile": object.union(good_input.dockerfile, {"base_image": "debian:10"})})
	result := data.release_shield with input as input_eol
	result.allow == false
	some warning in result.warnings
	warning.code == "OPA-005"
}

test_missing_healthcheck_is_warning_only if {
	input_no_health := object.union(good_input, {"dockerfile": object.union(good_input.dockerfile, {"healthcheck": false})})
	result := data.release_shield with input as input_no_health
	result.allow == true
	some warning in result.warnings
	warning.code == "OPA-006"
}

test_empty_sbom_is_warning_only if {
	input_empty_sbom := object.union(good_input, {"sbom": {"available": true, "components": 0}})
	result := data.release_shield with input as input_empty_sbom
	result.allow == true
	some warning in result.warnings
	warning.code == "OPA-007"
}


test_unapproved_base_blocks if {
    candidate := object.union(good_input, {"dockerfile": object.union(good_input.dockerfile, {"base_image": "unknown/app:1"})})
    result := data.release_shield with input as candidate
    not result.allow
    some v in result.violations
    v.code == "OPA-010"
}

test_invalid_digest_blocks if {
    candidate := object.union(good_input, {"image": object.union(good_input.image, {"digest": "sha256:abc"})})
    result := data.release_shield with input as candidate
    not result.allow
    some v in result.violations
    v.code == "OPA-011"
}


test_digest_pinned_release_is_allowed if {
    digest := good_input.image.digest
    candidate := object.union(good_input, {
        "image": {
            "ref": sprintf("registry.local/app@%s", [digest]),
            "tag": "",
            "digest": digest,
        },
    })
    result := data.release_shield with input as candidate
    result.allow == true
}

test_missing_tag_without_pinned_reference_blocks if {
    candidate := object.union(good_input, {
        "image": {
            "ref": "registry.local/app",
            "tag": "",
            "digest": good_input.image.digest,
        },
    })
    result := data.release_shield with input as candidate
    result.allow == false
    some v in result.violations
    v.code == "OPA-002"
}

test_mismatched_pinned_digest_blocks if {
    candidate := object.union(good_input, {
        "image": {
            "ref": "registry.local/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "tag": "",
            "digest": good_input.image.digest,
        },
    })
    result := data.release_shield with input as candidate
    result.allow == false
    some v in result.violations
    v.code == "OPA-002"
}

test_latest_with_separate_digest_still_blocks if {
    candidate := object.union(good_input, {
        "image": {
            "ref": "registry.local/app:latest",
            "tag": "latest",
            "digest": good_input.image.digest,
        },
    })
    result := data.release_shield with input as candidate
    result.allow == false
    some v in result.violations
    v.code == "OPA-002"
}

test_alpine_base_is_allowed if {
    candidate := object.union(good_input, {
        "dockerfile": object.union(good_input.dockerfile, {
            "base_image": "python:3.11-alpine3.22"
        })
    })
    result := data.release_shield with input as candidate
    result.allow == true
    count(result.violations) == 0
}

test_alpine_latest_base_is_blocked if {
    candidate := object.union(good_input, {
        "dockerfile": object.union(good_input.dockerfile, {
            "base_image": "python:alpine"
        })
    })
    result := data.release_shield with input as candidate
    result.allow == false
    some v in result.violations
    v.code == "OPA-010"
}

test_alpine_with_high_vulnerabilities_is_blocked if {
    candidate := object.union(good_input, {
        "dockerfile": object.union(good_input.dockerfile, {
            "base_image": "python:3.11-alpine3.22"
        }),
        "trivy": {
            "available": true,
            "critical": 0,
            "high": 1,
            "total": 1
        }
    })
    result := data.release_shield with input as candidate
    result.allow == false
    some v in result.violations
    v.code == "OPA-004"
}

test_alpine_with_critical_vulnerabilities_is_blocked if {
    candidate := object.union(good_input, {
        "dockerfile": object.union(good_input.dockerfile, {
            "base_image": "python:3.11-alpine3.22"
        }),
        "trivy": {
            "available": true,
            "critical": 1,
            "high": 0,
            "total": 1
        }
    })
    result := data.release_shield with input as candidate
    result.allow == false
    some v in result.violations
    v.code == "OPA-003"
}

