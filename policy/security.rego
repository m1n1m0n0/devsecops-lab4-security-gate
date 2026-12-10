# Kubernetes Deployment security policy (Lab 4, Task 1).
#
# Written in Rego v1 syntax ("deny contains msg if"), which Conftest 0.57+ (OPA 1.x) requires.
# The handout's v0 syntax ("deny[msg] {") only parses on Conftest 0.56 and older.
#
# Rules 1-5 are the handout's rules. They are written to fail CLOSED: a missing field counts
# as a violation, because Kubernetes' defaults for these fields are the insecure ones.
# Rules 6-9 are the Step 6.7 student challenge.
package main

containers contains container if {
	input.kind == "Deployment"
	some container in input.spec.template.spec.containers
}

# The image reference's last path segment, e.g. "nginx:1.27" for "registry:5000/nginx:1.27".
image_name(image) := name if {
	parts := split(image, "/")
	name := parts[count(parts) - 1]
}

# "nginx:latest" and "nginx" (no tag means latest) both count. A digest (@sha256:...) pins it.
uses_latest(image) if endswith(image, ":latest")

uses_latest(image) if {
	not contains(image, "@")
	not contains(image_name(image), ":")
}

# 1. Non-root. Handout: "runAsNonRoot != true" is undefined when the field is missing,
#    so a container with no securityContext passed. "not ... == true" also catches that.
deny contains msg if {
	some container in containers
	not container.securityContext.runAsNonRoot == true
	msg := sprintf("Container %s must run as non-root", [container.name])
}

# 2. Privileged mode (Kubernetes default is false, so only an explicit true is a violation).
deny contains msg if {
	some container in containers
	container.securityContext.privileged == true
	msg := sprintf("Container %s must not run in privileged mode", [container.name])
}

# 3. Latest tag, explicit or implied.
deny contains msg if {
	some container in containers
	uses_latest(container.image)
	msg := sprintf("Container %s must not use the latest image tag", [container.name])
}

# 4. CPU and memory limits. Handout only checked that "limits" exists, so limits: {} passed.
deny contains msg if {
	some container in containers
	some resource in ["cpu", "memory"]
	not container.resources.limits[resource]
	msg := sprintf("Container %s must define resource limits", [container.name])
}

# 5. Privilege escalation. Kubernetes defaults allowPrivilegeEscalation to true,
#    so it must be explicitly false (handout only denied an explicit true).
deny contains msg if {
	some container in containers
	not container.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("Container %s must disable privilege escalation", [container.name])
}

# 6. Challenge: read-only root filesystem.
deny contains msg if {
	some container in containers
	not container.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("Container %s must set readOnlyRootFilesystem: true", [container.name])
}

# 7. Challenge: at least two replicas (Kubernetes default is 1).
deny contains msg if {
	input.kind == "Deployment"
	object.get(input.spec, "replicas", 1) < 2
	msg := sprintf("Deployment %s must have at least two replicas", [input.metadata.name])
}

# 8. Challenge: CPU and memory requests.
deny contains msg if {
	some container in containers
	some resource in ["cpu", "memory"]
	not container.resources.requests[resource]
	msg := sprintf("Container %s must define %s requests", [container.name, resource])
}

# 9. Challenge: a specific non-root user ID (10000 or above, clear of system users).
#    Through a helper rule: "not x >= 10000" is NOT true when x is missing (the comparison is
#    undefined, so the whole body fails), which would let a container with no runAsUser pass.
deny contains msg if {
	some container in containers
	not specific_non_root_uid(container)
	msg := sprintf("Container %s must set runAsUser to a specific non-root UID (10000 or above)", [container.name])
}

specific_non_root_uid(container) if container.securityContext.runAsUser >= 10000
