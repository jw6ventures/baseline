package store_test

import (
	"testing"

	"github.com/jw6ventures/baseline/internal/model"
)

func TestContainerFacts(t *testing.T) {
	s := newTestStore(t)
	r := enroll(t, s, newToken(t, s, 0), "m1", "d1", "s1")
	ingestSection(t, s, r, model.SectionContainers, sampleContainers())

	rows, err := s.ListContainers(ctx, []string{r.HostID})
	if err != nil {
		t.Fatal(err)
	}
	var pgID string
	for _, x := range rows {
		if x.Name == "web-db-1" {
			pgID = x.CIID
		}
	}
	// The host's own CI has no container row, so it is absent.
	facts, err := s.ContainerFacts(ctx, []string{pgID, r.HostID})
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 {
		t.Fatalf("facts = %+v, want only the container", facts)
	}
	pg := facts[pgID]
	if pg["image"] != "postgres:17" || pg["engine"] != "docker" || pg["state"] != "running" ||
		pg["compose_project"] != "web" || pg["compose_service"] != "db" ||
		pg["label.com.docker.compose.project"] != "web" {
		t.Fatalf("facts = %+v", pg)
	}
	if _, ok := pg["health"]; ok {
		t.Fatalf("empty health is present: %+v", pg)
	}
}
