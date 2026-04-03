package sherlock

import "testing"

func TestStreamDetectorCloseAndResultCSV(t *testing.T) {
	d := NewStreamDetector()

	chunks := [][]byte{
		[]byte("name,age,city\n"),
		[]byte("Ali,30,Paris\n"),
		[]byte("Sara,25,Berlin\n"),
	}

	for _, chunk := range chunks {
		if _, err := d.Write(chunk); err != nil {
			t.Fatalf("write chunk: %v", err)
		}
	}

	meta, err := d.CloseAndResult()
	if err != nil {
		t.Fatalf("CloseAndResult returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "text/csv")
	assertSingleValue(t, meta, "csv_rows", "3")
	assertSingleValue(t, meta, "csv_columns", "3")
}

func TestStreamDetectorResultIsCached(t *testing.T) {
	d := NewStreamDetector()

	if _, err := d.Write([]byte("a,b\n1,2\n")); err != nil {
		t.Fatalf("write chunk: %v", err)
	}

	meta1, err := d.CloseAndResult()
	if err != nil {
		t.Fatalf("first CloseAndResult returned error: %v", err)
	}

	meta2, err := d.Result()
	if err != nil {
		t.Fatalf("second Result returned error: %v", err)
	}

	if len(meta1["mime"]) != 1 || len(meta2["mime"]) != 1 || meta1["mime"][0] != meta2["mime"][0] {
		t.Fatalf("expected cached result to match, got %v and %v", meta1["mime"], meta2["mime"])
	}
}

func TestStreamDetectorNil(t *testing.T) {
	var d *StreamDetector

	if _, err := d.Write([]byte("x")); err == nil {
		t.Fatal("expected write error for nil detector")
	}

	if err := d.Close(); err == nil {
		t.Fatal("expected close error for nil detector")
	}

	if _, err := d.Result(); err == nil {
		t.Fatal("expected result error for nil detector")
	}
}

func TestStreamDetectorEmptyInput(t *testing.T) {
	d := NewStreamDetector()

	meta, err := d.CloseAndResult()
	if err == nil {
		t.Fatalf("expected error, got meta=%v", meta)
	}

	if err.Error() != "empty input" {
		t.Fatalf("expected empty input error, got %v", err)
	}
}
