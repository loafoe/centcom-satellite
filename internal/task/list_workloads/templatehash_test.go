package list_workloads

import (
	"sort"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestTemplateHashes_ReportsOnlyTheChangedPart(t *testing.T) {
	base := func() corev1.PodTemplateSpec {
		return corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "1", "b": "2", "c": "3"}},
			Spec: corev1.PodSpec{
				InitContainers: []corev1.Container{{Name: "init", Image: "i:1"}},
				Containers:     []corev1.Container{{Name: "app", Image: "app:1", Env: []corev1.EnvVar{{Name: "X", Value: "1"}}}},
			},
		}
	}
	for name, tc := range map[string]struct {
		mutate func(*corev1.PodTemplateSpec)
		want   string
	}{
		"nothing": {func(*corev1.PodTemplateSpec) {}, ""},
		"image":   {func(p *corev1.PodTemplateSpec) { p.Spec.Containers[0].Image = "app:2" }, ""},
		"env":     {func(p *corev1.PodTemplateSpec) { p.Spec.Containers[0].Env[0].Value = "2" }, "env"},
		"resources": {func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Resources.Limits = corev1.ResourceList{"memory": resource.MustParse("1Gi")}
		}, "resources"},
		"command": {func(p *corev1.PodTemplateSpec) { p.Spec.InitContainers[0].Args = []string{"-v"} }, "command"},
		"probes": {func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].ReadinessProbe = &corev1.Probe{PeriodSeconds: 5}
		}, "probes"},
		"restart":    {func(p *corev1.PodTemplateSpec) { p.Annotations = map[string]string{"restartedAt": "now"} }, "metadata"},
		"volume":     {func(p *corev1.PodTemplateSpec) { p.Spec.Volumes = []corev1.Volume{{Name: "v"}} }, "other"},
		"scheduling": {func(p *corev1.PodTemplateSpec) { p.Spec.NodeSelector = map[string]string{"z": "1"} }, ""},
	} {
		changed := base()
		tc.mutate(&changed)
		before, after := templateHashes(base()), templateHashes(changed)
		var got []string
		for k := range before {
			if before[k] != after[k] {
				got = append(got, k)
			}
		}
		sort.Strings(got)
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s: changed parts %v, want %q", name, got, tc.want)
		}
	}
}
