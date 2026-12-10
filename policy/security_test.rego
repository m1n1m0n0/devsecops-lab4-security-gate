# Unit tests for security.rego. Run with: conftest verify --policy policy/
package main

good := {
	"kind": "Deployment",
	"metadata": {"name": "payment-app"},
	"spec": {
		"replicas": 2,
		"template": {"spec": {"containers": [{
			"name": "payment-container",
			"image": "python:3.12-slim",
			"securityContext": {
				"runAsNonRoot": true,
				"runAsUser": 10001,
				"privileged": false,
				"allowPrivilegeEscalation": false,
				"readOnlyRootFilesystem": true,
			},
			"resources": {
				"requests": {"memory": "128Mi", "cpu": "100m"},
				"limits": {"memory": "256Mi", "cpu": "500m"},
			},
		}]}},
	},
}

# Same Deployment with one container field replaced (object.remove first: object.union
# alone would merge nested objects, so securityContext: {} would keep the old values).
with_container(field, value) := object.union(good, {"spec": {"template": {"spec": {"containers": [
	object.union(object.remove(good.spec.template.spec.containers[0], [field]), {field: value}),
]}}}})

with_security(field, value) := with_container(
	"securityContext",
	object.union(good.spec.template.spec.containers[0].securityContext, {field: value}),
)

test_compliant_deployment_passes if {
	count(deny) == 0 with input as good
}

test_root_container_denied if {
	deny["Container payment-container must run as non-root"] with input as with_security("runAsNonRoot", false)
}

test_missing_security_context_denied if {
	# The handout's version of rules 1 and 5 let this through.
	bare := with_container("securityContext", {})
	deny["Container payment-container must run as non-root"] with input as bare
	deny["Container payment-container must disable privilege escalation"] with input as bare
}

test_privileged_denied if {
	deny["Container payment-container must not run in privileged mode"] with input as with_security("privileged", true)
}

test_latest_tag_denied if {
	deny["Container payment-container must not use the latest image tag"] with input as with_container("image", "nginx:latest")
}

test_untagged_image_denied if {
	deny["Container payment-container must not use the latest image tag"] with input as with_container("image", "nginx")
}

test_registry_port_is_not_a_tag if {
	deny["Container payment-container must not use the latest image tag"] with input as with_container("image", "registry.local:5000/nginx")
}

test_pinned_tag_and_digest_allowed if {
	not deny["Container payment-container must not use the latest image tag"] with input as with_container("image", "registry.local:5000/nginx:1.27")
	not deny["Container payment-container must not use the latest image tag"] with input as with_container("image", "nginx@sha256:0000000000000000000000000000000000000000000000000000000000000000")
}

test_missing_limits_denied if {
	deny["Container payment-container must define resource limits"] with input as with_container("resources", {"requests": {"memory": "128Mi", "cpu": "100m"}})
}

test_partial_limits_denied if {
	deny["Container payment-container must define resource limits"] with input as with_container("resources", {"requests": {"memory": "128Mi", "cpu": "100m"}, "limits": {"cpu": "500m"}})
}

test_privilege_escalation_denied if {
	deny["Container payment-container must disable privilege escalation"] with input as with_security("allowPrivilegeEscalation", true)
}

test_writable_root_filesystem_denied if {
	deny["Container payment-container must set readOnlyRootFilesystem: true"] with input as with_security("readOnlyRootFilesystem", false)
}

test_single_replica_denied if {
	deny["Deployment payment-app must have at least two replicas"] with input as object.union(good, {"spec": {"replicas": 1}})
}

test_missing_requests_denied if {
	deny["Container payment-container must define memory requests"] with input as with_container("resources", {"limits": {"memory": "256Mi", "cpu": "500m"}, "requests": {"cpu": "100m"}})
}

test_low_uid_denied if {
	deny["Container payment-container must set runAsUser to a specific non-root UID (10000 or above)"] with input as with_security("runAsUser", 0)
}

test_missing_uid_denied if {
	no_uid := with_container("securityContext", object.remove(good.spec.template.spec.containers[0].securityContext, ["runAsUser"]))
	deny["Container payment-container must set runAsUser to a specific non-root UID (10000 or above)"] with input as no_uid
}

test_bare_container_fails_every_container_rule if {
	# No securityContext, no resources, untagged image: only the privileged rule may pass
	# (Kubernetes defaults privileged to false). 8 container messages + the replica rule.
	bare := object.union(good, {"spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "bare", "image": "nginx"}]}}}})
	count(deny) == 9 with input as bare
}

test_other_kinds_ignored if {
	count(deny) == 0 with input as {"kind": "Service", "metadata": {"name": "svc"}, "spec": {}}
}
