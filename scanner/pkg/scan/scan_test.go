package scan

import "testing"

const privilegedPod = `apiVersion: v1
kind: Pod
metadata:
  name: bad
spec:
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
`

func TestRunReturnsReportForSource(t *testing.T) {
	rep, err := Run(Request{Manifest: privilegedPod, Source: "bad.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if rep == nil {
		t.Fatal("nil report")
	}
	if rep.Source != "bad.yaml" {
		t.Errorf("Source = %q, want bad.yaml", rep.Source)
	}
	if rep.ScanID == "" || rep.CreatedAt == "" {
		t.Errorf("ScanID/CreatedAt not set: %q %q", rep.ScanID, rep.CreatedAt)
	}
	// Without pluto/polaris/kube-score on PATH the scan still returns findings
	// (YAML lint plus one NOTRUN finding per missing tool), never an empty report.
	if len(rep.Findings) == 0 {
		t.Error("expected at least one finding")
	}
	if rep.Summary.Total != len(rep.Findings) {
		t.Errorf("Summary.Total = %d, report has %d findings", rep.Summary.Total, len(rep.Findings))
	}
}

func TestRunInvalidYAMLDoesNotPanic(t *testing.T) {
	rep, err := Run(Request{Manifest: "kind: [unclosed", Source: "broken.yaml"})
	if err != nil {
		return // an error is an acceptable outcome; a panic is not
	}
	if rep == nil {
		t.Fatal("nil report without error")
	}
}
