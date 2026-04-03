package sherlock

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestBytesDetectPNG(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 2, 3))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "image/png")
	assertSingleValue(t, meta, "type", "image")
	assertSingleValue(t, meta, "width", "2")
	assertSingleValue(t, meta, "height", "3")
	assertSingleValue(t, meta, "resolution", "2x3")
}

func TestReaderDetectCSV(t *testing.T) {
	data := "name,age,city\nAli,30,Paris\nSara,25,Berlin\n"

	meta, err := ReaderDetect(bytes.NewReader([]byte(data)))
	if err != nil {
		t.Fatalf("ReaderDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "text/csv")
	assertSingleValue(t, meta, "csv_rows", "3")
	assertSingleValue(t, meta, "csv_columns", "3")
	assertSingleValue(t, meta, "csv_consistent_columns", "true")
	assertSingleValue(t, meta, "csv_header", "name,age,city")
}

func TestBytesDetectMP4(t *testing.T) {
	// Minimal MP4-style ftyp box:
	// [size=24]["ftyp"]["isom"][minor version=512]["isom"]["iso2"]
	data := []byte{
		0x00, 0x00, 0x00, 0x18,
		'f', 't', 'y', 'p',
		'i', 's', 'o', 'm',
		0x00, 0x00, 0x02, 0x00,
		'i', 's', 'o', 'm',
		'i', 's', 'o', '2',
	}

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "video/mp4")
	assertSingleValue(t, meta, "type", "video")
	assertSingleValue(t, meta, "video_major_brand", "isom")
	assertSingleValue(t, meta, "video_minor_version", "512")
	assertContains(t, meta, "video_compatible_brand", "isom")
	assertContains(t, meta, "video_compatible_brand", "iso2")
}

func TestReaderDetectReadError(t *testing.T) {
	_, err := ReaderDetect(errorReader{})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestBytesDetectEmptyInput(t *testing.T) {
	_, err := BytesDetect(nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestBytesDetectPDFEncrypted(t *testing.T) {
	data := []byte("%PDF-1.7\n1 0 obj\n<< /Encrypt 2 0 R /Linearized 1 >>\nendobj\n2 0 obj\n<< /Type /Page >>\nendobj\n")

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/pdf")
	assertSingleValue(t, meta, "pdf_version", "1.7")
	assertSingleValue(t, meta, "pdf_encrypted", "true")
	assertSingleValue(t, meta, "pdf_linearized", "true")
	assertSingleValue(t, meta, "pdf_pages_approx", "1")
}

func TestBytesDetectPSD(t *testing.T) {
	// Minimal PSD header (26 bytes).
	data := make([]byte, 26)
	copy(data[:4], []byte("8BPS"))
	binary.BigEndian.PutUint16(data[4:6], 1)   // version
	binary.BigEndian.PutUint16(data[12:14], 3) // channels
	binary.BigEndian.PutUint32(data[14:18], 10)
	binary.BigEndian.PutUint32(data[18:22], 20)
	binary.BigEndian.PutUint16(data[22:24], 8) // depth
	binary.BigEndian.PutUint16(data[24:26], 3) // RGB color mode

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "image/vnd.adobe.photoshop")
	assertSingleValue(t, meta, "width", "20")
	assertSingleValue(t, meta, "height", "10")
	assertSingleValue(t, meta, "bit_depth", "8")
}

func TestBytesDetectXLSX(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeZipFile(t, zw, "[Content_Types].xml", []byte("<Types></Types>"))
	writeZipFile(t, zw, "xl/workbook.xml", []byte("<workbook></workbook>"))
	writeZipFile(t, zw, "xl/worksheets/sheet1.xml", []byte("<worksheet></worksheet>"))

	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	assertSingleValue(t, meta, "zip_valid", "true")
	assertSingleValue(t, meta, "zip_entries", "3")
	assertContains(t, meta, "zip_entry_name", "xl/workbook.xml")
}

func TestBytesDetectDOCX(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeZipFile(t, zw, "[Content_Types].xml", []byte("<Types></Types>"))
	writeZipFile(t, zw, "word/document.xml", []byte("<w:document></w:document>"))

	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	assertSingleValue(t, meta, "zip_valid", "true")
}

func TestBytesDetectPPTX(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeZipFile(t, zw, "[Content_Types].xml", []byte("<Types></Types>"))
	writeZipFile(t, zw, "ppt/presentation.xml", []byte("<p:presentation></p:presentation>"))

	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/vnd.openxmlformats-officedocument.presentationml.presentation")
	assertSingleValue(t, meta, "zip_valid", "true")
}

func TestBytesDetectELF(t *testing.T) {
	data := []byte{
		0x7F, 'E', 'L', 'F',
		0x02, // 64-bit
		0x01, // little-endian
		0x01, // ELF version
	}
	data = append(data, make([]byte, 64)...) // pad

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/x-elf")
	assertSingleValue(t, meta, "executable", "true")
	assertSingleValue(t, meta, "executable_format", "elf")
	assertSingleValue(t, meta, "architecture_bits", "64")
	assertSingleValue(t, meta, "endianness", "little")
}

func TestBytesDetectPE(t *testing.T) {
	data := make([]byte, 256)
	copy(data[:2], []byte("MZ"))
	binary.LittleEndian.PutUint32(data[0x3C:0x40], 0x80)
	copy(data[0x80:0x84], []byte("PE\x00\x00"))
	binary.LittleEndian.PutUint16(data[0x84:0x86], 0x8664) // x86_64

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/vnd.microsoft.portable-executable")
	assertSingleValue(t, meta, "executable", "true")
	assertSingleValue(t, meta, "executable_format", "pe")
	assertSingleValue(t, meta, "pe_machine", "0x8664")
}

func TestBytesDetectMachO(t *testing.T) {
	data := []byte{0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x00}

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/x-mach-binary")
	assertSingleValue(t, meta, "executable", "true")
	assertSingleValue(t, meta, "executable_format", "mach-o")
}

func TestBytesDetectDMG(t *testing.T) {
	data := make([]byte, 1024)
	copy(data[len(data)-512:len(data)-508], []byte("koly"))

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/x-apple-diskimage")
	assertSingleValue(t, meta, "dmg_valid", "true")
}

func TestBytesDetectShellScriptShebang(t *testing.T) {
	data := []byte("#!/bin/zsh\necho hello\n")

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "text/x-shellscript")
	assertSingleValue(t, meta, "type", "text")
}

func TestBytesDetectHEICBrand(t *testing.T) {
	// Minimal BMFF ftyp with heic major brand.
	data := []byte{
		0x00, 0x00, 0x00, 0x18,
		'f', 't', 'y', 'p',
		'h', 'e', 'i', 'c',
		0x00, 0x00, 0x00, 0x00,
		'm', 'i', 'f', '1',
		'h', 'e', 'i', 'c',
	}

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "image/heic")
	assertSingleValue(t, meta, "type", "image")
}

func TestBytesDetectHEICSizeFromISPE(t *testing.T) {
	ftyp := []byte{
		0x00, 0x00, 0x00, 0x18,
		'f', 't', 'y', 'p',
		'h', 'e', 'i', 'c',
		0x00, 0x00, 0x00, 0x00,
		'm', 'i', 'f', '1',
		'h', 'e', 'i', 'c',
	}
	ispe := []byte{
		0x00, 0x00, 0x00, 0x14,
		'i', 's', 'p', 'e',
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x07, 0x80, // 1920
		0x00, 0x00, 0x04, 0x38, // 1080
	}

	data := append(ftyp, ispe...)

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "image/heic")
	assertSingleValue(t, meta, "heif_major_brand", "heic")
	assertSingleValue(t, meta, "heif_width", "1920")
	assertSingleValue(t, meta, "heif_height", "1080")
	assertSingleValue(t, meta, "width", "1920")
	assertSingleValue(t, meta, "height", "1080")
	assertSingleValue(t, meta, "resolution", "1920x1080")
}

func TestBytesDetectEPUB(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeZipFile(t, zw, "mimetype", []byte("application/epub+zip"))
	writeZipFile(t, zw, "META-INF/container.xml", []byte("<container></container>"))

	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/epub+zip")
}

func TestBytesDetectQuickTimeByMoov(t *testing.T) {
	data := []byte{0x00, 0x00, 0x00, 0x20, 'm', 'o', 'o', 'v'}

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "video/quicktime")
}

func TestBytesDetectOgg(t *testing.T) {
	data := []byte{'O', 'g', 'g', 'S', 0x00}

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/ogg")
}

func TestBytesDetectFlac(t *testing.T) {
	data := []byte{'f', 'L', 'a', 'C', 0x00, 0x00, 0x00}

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "audio/flac")
}

func TestBytesDetectTorrent(t *testing.T) {
	data := []byte("d8:announce13:http://x/4:infod4:name4:teste")

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/x-bittorrent")
}

func TestBytesDetectDMGWithOffsetTrailer(t *testing.T) {
	data := make([]byte, 2048)
	copy(data[1024:1028], []byte("koly"))

	meta, err := BytesDetect(data)
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}

	assertSingleValue(t, meta, "mime", "application/x-apple-diskimage")
	assertSingleValue(t, meta, "dmg_valid", "true")
	assertSingleValue(t, meta, "dmg_trailer_at_standard_position", "false")
}

func TestBytesDetectGZIP(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Name = "test.csv"
	zw.Comment = "sample"
	if _, err := zw.Write([]byte("a,b\n1,2\n")); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}
	assertSingleValue(t, meta, "mime", "application/gzip")
	assertSingleValue(t, meta, "gzip_valid", "true")
	assertSingleValue(t, meta, "gzip_name", "test.csv")
	assertSingleValue(t, meta, "gzip_comment", "sample")
}

func TestBytesDetectTAR(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("hello")
	hdr := &tar.Header{
		Name: "hello.txt",
		Mode: 0o600,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("write tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}

	meta, err := BytesDetect(buf.Bytes())
	if err != nil {
		t.Fatalf("BytesDetect returned error: %v", err)
	}
	assertSingleValue(t, meta, "mime", "application/x-tar")
	assertSingleValue(t, meta, "tar_valid", "true")
	assertContains(t, meta, "tar_entry_name", "hello.txt")
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) {
	return 0, errors.New("boom")
}

func assertSingleValue(t *testing.T, meta map[string][]string, key, expected string) {
	t.Helper()
	values, ok := meta[key]
	if !ok {
		t.Fatalf("missing key %q", key)
	}
	if len(values) != 1 {
		t.Fatalf("expected one value for %q, got %v", key, values)
	}
	if values[0] != expected {
		t.Fatalf("key %q: expected %q, got %q", key, expected, values[0])
	}
}

func assertContains(t *testing.T, meta map[string][]string, key, expected string) {
	t.Helper()
	values, ok := meta[key]
	if !ok {
		t.Fatalf("missing key %q", key)
	}
	for _, v := range values {
		if v == expected {
			return
		}
	}
	t.Fatalf("key %q: expected to contain %q, got %v", key, expected, values)
}

func writeZipFile(t *testing.T, zw *zip.Writer, name string, data []byte) {
	t.Helper()
	w, err := zw.Create(name)
	if err != nil {
		t.Fatalf("create zip file %q: %v", name, err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("write zip file %q: %v", name, err)
	}
}
