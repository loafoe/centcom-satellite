package list_workloads

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
)

// templateHashes returns a short hash per part of a pod template: env,
// resources, command, probes, metadata (labels and annotations) and other
// (the rest of the pod spec). Comparing two results says which part changed.
//
// Images are left out (callers see them), as are node selector, affinity,
// topology spread and tolerations (returned in full elsewhere).
func templateHashes(template corev1.PodTemplateSpec) map[string]string {
	env := map[string]any{}
	resources := map[string]any{}
	command := map[string]any{}
	probes := map[string]any{}

	rest := template.Spec.DeepCopy()
	rest.NodeSelector, rest.Affinity, rest.TopologySpreadConstraints, rest.Tolerations = nil, nil, nil, nil
	strip := func(prefix string, containers []corev1.Container) {
		for i := range containers {
			c := &containers[i]
			key := prefix + c.Name
			env[key] = []any{c.Env, c.EnvFrom}
			resources[key] = c.Resources
			command[key] = []any{c.Command, c.Args}
			probes[key] = []any{c.LivenessProbe, c.ReadinessProbe, c.StartupProbe}
			c.Env, c.EnvFrom, c.Command, c.Args, c.Image = nil, nil, nil, nil, ""
			c.Resources = corev1.ResourceRequirements{}
			c.LivenessProbe, c.ReadinessProbe, c.StartupProbe = nil, nil, nil
		}
	}
	strip("init/", rest.InitContainers)
	strip("", rest.Containers)

	return map[string]string{
		"env":       shortHash(env),
		"resources": shortHash(resources),
		"command":   shortHash(command),
		"probes":    shortHash(probes),
		"metadata":  shortHash([]any{template.Labels, template.Annotations}),
		"other":     shortHash(rest),
	}
}

// shortHash hashes v's JSON encoding, which orders map keys.
func shortHash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}
