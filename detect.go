package sherlock

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"image"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/rwcarlsen/goexif/exif"
	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/tiff"
	_ "golang.org/x/image/webp"
)

const (
	detectorVersion = "2"
	sniffBytes      = 4096
)

type signature struct {
	offset int
	prefix []byte
	mime   string
}

var signatures = []signature{
	// Images
	{prefix: []byte("GIF87a"), mime: "image/gif"},
	{prefix: []byte("GIF89a"), mime: "image/gif"},
	{prefix: []byte("\xff\xd8\xff"), mime: "image/jpeg"},
	{prefix: []byte{137, 'P', 'N', 'G', '\r', '\n', 26, 10}, mime: "image/png"},
	{offset: 8, prefix: []byte("WEBP"), mime: "image/webp"},
	{prefix: []byte{0x49, 0x49, 0x2A, 0x00}, mime: "image/tiff"},
	{prefix: []byte{0x4D, 0x4D, 0x00, 0x2A}, mime: "image/tiff"},
	{prefix: []byte("BM"), mime: "image/bmp"},
	{prefix: []byte{0x00, 0x00, 0x01, 0x00}, mime: "image/x-icon"},
	{prefix: []byte("8BPS"), mime: "image/vnd.adobe.photoshop"},
	{prefix: []byte("gimp xcf "), mime: "image/x-xcf"},

	// Archives and containers
	{prefix: []byte{0x50, 0x4B, 0x03, 0x04}, mime: "application/zip"},
	{prefix: []byte{0x50, 0x4B, 0x05, 0x06}, mime: "application/zip"},
	{prefix: []byte{0x50, 0x4B, 0x07, 0x08}, mime: "application/zip"},
	{prefix: []byte{0x1F, 0x8B, 0x08}, mime: "application/gzip"},
	{prefix: []byte("BZh"), mime: "application/x-bzip2"},
	{prefix: []byte{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, mime: "application/x-xz"},
	{prefix: []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, mime: "application/x-7z-compressed"},
	{prefix: []byte("Rar!\x1A\x07\x00"), mime: "application/vnd.rar"},
	{prefix: []byte("Rar!\x1A\x07\x01\x00"), mime: "application/vnd.rar"},
	{offset: 257, prefix: []byte("ustar"), mime: "application/x-tar"},
	{prefix: []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, mime: "application/x-ole-storage"},
	{prefix: []byte("d8:announce"), mime: "application/x-bittorrent"},
	{prefix: []byte("{\\rtf"), mime: "text/rtf"},

	// Video / audio
	{prefix: []byte{0x1A, 0x45, 0xDF, 0xA3}, mime: "video/webm"},
	{prefix: []byte("FLV"), mime: "video/x-flv"},
	{prefix: []byte{0x00, 0x00, 0x01, 0xBA}, mime: "video/mpeg"},
	{prefix: []byte{0x00, 0x00, 0x01, 0xB3}, mime: "video/mpeg"},
	{offset: 8, prefix: []byte("AVI "), mime: "video/x-msvideo"},
	{offset: 8, prefix: []byte("WAVE"), mime: "audio/wav"},
	{offset: 8, prefix: []byte("AIFF"), mime: "audio/x-aiff"},
	{offset: 8, prefix: []byte("AIFC"), mime: "audio/x-aiff"},
	{prefix: []byte("fLaC"), mime: "audio/flac"},
	{prefix: []byte("OggS"), mime: "application/ogg"},
	{prefix: []byte("MThd"), mime: "audio/midi"},
	{prefix: []byte("ID3"), mime: "audio/mpeg"},
	{prefix: []byte{0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C}, mime: "video/x-ms-asf"},
	{offset: 4, prefix: []byte("ftyp"), mime: "video/mp4"},
	{offset: 4, prefix: []byte("moov"), mime: "video/quicktime"},
	{offset: 4, prefix: []byte("mdat"), mime: "video/quicktime"},

	// Documents
	{prefix: []byte("%PDF"), mime: "application/pdf"},

	// Executables / binaries
	{prefix: []byte{0x7F, 'E', 'L', 'F'}, mime: "application/x-elf"},
	{prefix: []byte("MZ"), mime: "application/vnd.microsoft.portable-executable"},
	{prefix: []byte{0xFE, 0xED, 0xFA, 0xCE}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xCE, 0xFA, 0xED, 0xFE}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xFE, 0xED, 0xFA, 0xCF}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xCF, 0xFA, 0xED, 0xFE}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xCA, 0xFE, 0xBA, 0xBE}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xBE, 0xBA, 0xFE, 0xCA}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xCA, 0xFE, 0xBA, 0xBF}, mime: "application/x-mach-binary"},
	{prefix: []byte{0xBF, 0xBA, 0xFE, 0xCA}, mime: "application/x-mach-binary"},
}

// ReaderDetect reads all bytes from r and returns metadata for the payload.
func ReaderDetect(r io.Reader) (map[string][]string, error) {
	if r == nil {
		return nil, errors.New("nil reader")
	}

	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}

	return BytesDetect(data)
}

// BytesDetect returns metadata extracted from raw bytes.
func BytesDetect(b []byte) (map[string][]string, error) {
	if len(b) == 0 {
		return nil, errors.New("empty input")
	}

	meta := make(map[string][]string)
	add(meta, "detector_version", detectorVersion)
	add(meta, "size_bytes", strconv.Itoa(len(b)))

	mime := detectMIME(b)
	mime = refineMimeByContainer(b, mime)

	add(meta, "mime", mime)

	if slash := strings.IndexByte(mime, '/'); slash > 0 {
		add(meta, "type", mime[:slash])
		add(meta, "subtype", mime[slash+1:])
	}

	switch {
	case strings.HasPrefix(mime, "image/"):
		extractImageMetadata(meta, b, mime)
		if mime == "image/vnd.adobe.photoshop" {
			extractPSDMetadata(meta, b)
		}
	case mime == "text/csv":
		extractCSVMetadata(meta, b)
	case strings.HasPrefix(mime, "video/"):
		extractVideoMetadata(meta, b, mime)
	case mime == "application/pdf":
		extractPDFMetadata(meta, b)
	case strings.HasPrefix(mime, "application/zip"):
		extractZIPMetadata(meta, b)
	case mime == "application/gzip":
		extractGZIPMetadata(meta, b)
	case mime == "application/x-tar":
		extractTARMetadata(meta, b)
	case mime == "application/x-ole-storage":
		extractOLEMetadata(meta, b)
	case mime == "application/vnd.ms-excel", mime == "application/msword", mime == "application/vnd.ms-powerpoint":
		extractOLEMetadata(meta, b)
	case mime == "application/x-elf", mime == "application/vnd.microsoft.portable-executable", mime == "application/x-msdos-program", mime == "application/x-mach-binary":
		extractExecutableMetadata(meta, b, mime)
	case mime == "application/x-apple-diskimage":
		extractDMGMetadata(meta, b)
	}

	// Cross-cutting extraction for generic containers.
	if looksLikeZIP(b) && !strings.HasPrefix(mime, "application/zip") {
		extractZIPMetadata(meta, b)
	}

	return meta, nil
}

func detectMIME(b []byte) string {
	if isSVG(b) {
		return "image/svg+xml"
	}
	if scriptMIME, ok := detectShebangMIME(b); ok {
		return scriptMIME
	}
	if looksLikeDMG(b) {
		return "application/x-apple-diskimage"
	}
	if heif := detectHEIFBrandMIME(b); heif != "" {
		return heif
	}
	if looksLikePE(b) {
		return "application/vnd.microsoft.portable-executable"
	}
	if looksLikeELF(b) {
		return "application/x-elf"
	}
	if looksLikeMachO(b) {
		return "application/x-mach-binary"
	}
	if m := detectBySignature(b); m != "" {
		if m == "video/mp4" && !looksLikeMP4(b) {
			// For offset-only signature collisions, keep checking.
		} else {
			return m
		}
	}

	sniff := b
	if len(sniff) > sniffBytes {
		sniff = sniff[:sniffBytes]
	}

	contentType := http.DetectContentType(sniff)
	contentType = strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])

	if contentType == "text/plain" && looksLikeCSV(b) {
		return "text/csv"
	}
	if contentType == "application/octet-stream" {
		switch {
		case looksLikeMP4(b):
			return "video/mp4"
		case looksLikePE(b):
			return "application/vnd.microsoft.portable-executable"
		case looksLikeELF(b):
			return "application/x-elf"
		case looksLikeMachO(b):
			return "application/x-mach-binary"
		case looksLikeDMG(b):
			return "application/x-apple-diskimage"
		case looksLikeDOSCOM(b):
			return "application/x-msdos-program"
		case looksLikeTorrent(b):
			return "application/x-bittorrent"
		case looksLikeCSV(b):
			return "text/csv"
		case looksLikeZIP(b):
			return "application/zip"
		case looksLikeTAR(b):
			return "application/x-tar"
		}
	}
	return contentType
}

func refineMimeByContainer(b []byte, mime string) string {
	switch mime {
	case "application/zip":
		return detectZipBasedMIME(b)
	case "application/x-ole-storage":
		return detectOLEBasedMIME(b)
	case "video/mp4":
		if major, _, ok := parseMP4FileTypeBox(b); ok {
			switch major {
			case "qt  ":
				return "video/quicktime"
			case "M4A ", "M4B ", "isom", "iso2", "avc1", "mp41", "mp42":
				return "video/mp4"
			case "3gp4", "3gp5", "3gp6", "3gg6":
				return "video/3gpp"
			}
		}
	}
	return mime
}

func detectBySignature(b []byte) string {
	for _, sig := range signatures {
		end := sig.offset + len(sig.prefix)
		if len(b) >= end && bytes.Equal(b[sig.offset:end], sig.prefix) {
			return sig.mime
		}
	}
	return ""
}

func extractImageMetadata(meta map[string][]string, b []byte, mime string) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err == nil {
		add(meta, "image_format", format)
		add(meta, "width", strconv.Itoa(cfg.Width))
		add(meta, "height", strconv.Itoa(cfg.Height))
		add(meta, "resolution", fmt.Sprintf("%dx%d", cfg.Width, cfg.Height))
	}

	if mime == "image/heic" || mime == "image/heif" || mime == "image/avif" {
		extractHEIFMetadata(meta, b)
	}

	// EXIF can provide camera model, timestamps, and GPS location.
	x, err := decodeEXIFFromAnyContainer(b)
	if err != nil {
		return
	}

	if tm, err := x.DateTime(); err == nil {
		add(meta, "datetime", tm.UTC().Format("2006-01-02T15:04:05Z"))
	}
	if makeTag, err := x.Get(exif.Make); err == nil {
		add(meta, "camera_make", strings.TrimSpace(makeTag.String()))
	}
	if modelTag, err := x.Get(exif.Model); err == nil {
		add(meta, "camera_model", strings.TrimSpace(modelTag.String()))
	}

	if lat, long, err := x.LatLong(); err == nil {
		add(meta, "location_latitude", strconv.FormatFloat(lat, 'f', 6, 64))
		add(meta, "location_longitude", strconv.FormatFloat(long, 'f', 6, 64))
		add(meta, "location", fmt.Sprintf("%.6f,%.6f", lat, long))
	}
}

func extractHEIFMetadata(meta map[string][]string, b []byte) {
	if major, _, ok := parseMP4FileTypeBox(b); ok {
		add(meta, "heif_major_brand", strings.TrimSpace(major))
		for _, brand := range parseMP4CompatibleBrands(b) {
			add(meta, "heif_compatible_brand", strings.TrimSpace(brand))
		}
	}

	w, h, ok := parseHEIFImageSize(b)
	if !ok {
		return
	}
	add(meta, "heif_width", strconv.Itoa(w))
	add(meta, "heif_height", strconv.Itoa(h))

	if len(meta["width"]) == 0 {
		add(meta, "width", strconv.Itoa(w))
	}
	if len(meta["height"]) == 0 {
		add(meta, "height", strconv.Itoa(h))
	}
	if len(meta["resolution"]) == 0 {
		add(meta, "resolution", fmt.Sprintf("%dx%d", w, h))
	}
}

func parseHEIFImageSize(b []byte) (width, height int, ok bool) {
	if len(b) < 20 {
		return 0, 0, false
	}

	bestArea := 0
	for i := 4; i+16 <= len(b); i++ {
		if !bytes.Equal(b[i:i+4], []byte("ispe")) {
			continue
		}
		boxStart := i - 4
		boxSize := int(binary.BigEndian.Uint32(b[boxStart:i]))
		if boxSize < 20 {
			continue
		}
		boxEnd := boxStart + boxSize
		if boxEnd > len(b) {
			continue
		}

		w := int(binary.BigEndian.Uint32(b[i+8 : i+12]))
		h := int(binary.BigEndian.Uint32(b[i+12 : i+16]))
		if w <= 0 || h <= 0 {
			continue
		}
		area := w * h
		if area > bestArea {
			bestArea = area
			width = w
			height = h
			ok = true
		}
	}

	return width, height, ok
}

func decodeEXIFFromAnyContainer(b []byte) (*exif.Exif, error) {
	// First attempt for formats exif can parse directly.
	x, err := exif.Decode(bytes.NewReader(b))
	if err == nil {
		return x, nil
	}

	// HEIF/AVIF often embed EXIF blocks.
	if idx := bytes.Index(b, []byte("Exif\x00\x00")); idx >= 0 && idx+6 < len(b) {
		x, err := exif.Decode(bytes.NewReader(b[idx+6:]))
		if err == nil {
			return x, nil
		}
	}

	// Fallback: attempt from TIFF header positions in container payload.
	for i := 0; i+4 <= len(b); i++ {
		if bytes.Equal(b[i:i+4], []byte{0x49, 0x49, 0x2A, 0x00}) || bytes.Equal(b[i:i+4], []byte{0x4D, 0x4D, 0x00, 0x2A}) {
			x, err := exif.Decode(bytes.NewReader(b[i:]))
			if err == nil {
				return x, nil
			}
		}
	}

	return nil, err
}

func extractPSDMetadata(meta map[string][]string, b []byte) {
	if len(b) < 26 || string(b[:4]) != "8BPS" {
		return
	}
	version := binary.BigEndian.Uint16(b[4:6])
	channels := binary.BigEndian.Uint16(b[12:14])
	height := binary.BigEndian.Uint32(b[14:18])
	width := binary.BigEndian.Uint32(b[18:22])
	depth := binary.BigEndian.Uint16(b[22:24])
	colorMode := binary.BigEndian.Uint16(b[24:26])

	add(meta, "psd_version", strconv.FormatUint(uint64(version), 10))
	add(meta, "channels", strconv.FormatUint(uint64(channels), 10))
	add(meta, "width", strconv.FormatUint(uint64(width), 10))
	add(meta, "height", strconv.FormatUint(uint64(height), 10))
	add(meta, "resolution", fmt.Sprintf("%dx%d", width, height))
	add(meta, "bit_depth", strconv.FormatUint(uint64(depth), 10))
	add(meta, "color_mode", strconv.FormatUint(uint64(colorMode), 10))
}

func extractCSVMetadata(meta map[string][]string, b []byte) {
	reader := csv.NewReader(bytes.NewReader(b))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true

	const maxRows = 1000
	rows := 0
	maxCols := 0
	first := []string(nil)
	consistent := true
	firstCols := -1

	for rows < maxRows {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}

		if rows == 0 {
			first = append(first, record...)
			firstCols = len(record)
		}
		if firstCols >= 0 && len(record) != firstCols {
			consistent = false
		}
		if len(record) > maxCols {
			maxCols = len(record)
		}
		rows++
	}

	if rows == 0 {
		return
	}

	add(meta, "csv_rows", strconv.Itoa(rows))
	add(meta, "csv_columns", strconv.Itoa(maxCols))
	add(meta, "csv_consistent_columns", strconv.FormatBool(consistent))
	if len(first) > 0 {
		add(meta, "csv_header", strings.Join(first, ","))
	}
}

func extractVideoMetadata(meta map[string][]string, b []byte, mime string) {
	switch mime {
	case "video/mp4", "video/quicktime", "video/3gpp":
		major, minor, ok := parseMP4FileTypeBox(b)
		if ok {
			add(meta, "video_major_brand", major)
			add(meta, "video_minor_version", strconv.FormatUint(uint64(minor), 10))
			for _, brand := range parseMP4CompatibleBrands(b) {
				add(meta, "video_compatible_brand", brand)
			}
		}
	case "video/webm":
		if bytes.Contains(b, []byte("webm")) {
			add(meta, "video_container", "webm")
		}
	case "video/x-msvideo":
		add(meta, "video_container", "avi")
	case "video/x-flv":
		if len(b) >= 4 {
			add(meta, "flv_version", strconv.Itoa(int(b[3])))
		}
	case "video/x-ms-asf":
		add(meta, "video_container", "asf")
	}

	if bytes.Contains(bytes.ToLower(sampleBytes(b, sniffBytes)), []byte("matroska")) {
		add(meta, "video_container", "matroska")
	}
}

func looksLikeMP4(b []byte) bool {
	_, _, ok := parseMP4FileTypeBox(b)
	return ok
}

func parseMP4FileTypeBox(b []byte) (majorBrand string, minorVersion uint32, ok bool) {
	if len(b) < 16 {
		return "", 0, false
	}
	boxSize := binary.BigEndian.Uint32(b[:4])
	if boxSize < 16 || int(boxSize) > len(b) {
		return "", 0, false
	}
	if string(b[4:8]) != "ftyp" {
		return "", 0, false
	}
	return string(b[8:12]), binary.BigEndian.Uint32(b[12:16]), true
}

func parseMP4CompatibleBrands(b []byte) []string {
	if len(b) < 16 {
		return nil
	}
	boxSize := binary.BigEndian.Uint32(b[:4])
	if boxSize < 16 || int(boxSize) > len(b) || string(b[4:8]) != "ftyp" {
		return nil
	}

	var out []string
	for i := 16; i+4 <= int(boxSize); i += 4 {
		out = append(out, string(b[i:i+4]))
	}
	return out
}

func detectHEIFBrandMIME(b []byte) string {
	major, _, ok := parseMP4FileTypeBox(b)
	if !ok {
		return ""
	}
	switch strings.TrimSpace(major) {
	case "heic", "heix", "hevc", "hevx", "heis", "hevm", "hevs":
		return "image/heic"
	case "heif", "mif1", "msf1":
		return "image/heif"
	case "avif":
		return "image/avif"
	default:
		return ""
	}
}

func detectZipBasedMIME(b []byte) string {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return "application/zip"
	}

	fileNames := map[string]bool{}
	hasPrefix := func(prefix string) bool {
		for _, f := range zr.File {
			if strings.HasPrefix(f.Name, prefix) {
				return true
			}
		}
		return false
	}
	for _, f := range zr.File {
		fileNames[f.Name] = true
	}

	// OpenDocument spreadsheet.
	if mimeType := readZIPSmallFile(zr, "mimetype"); mimeType == "application/epub+zip" {
		return mimeType
	}
	if mimeType := readZIPSmallFile(zr, "mimetype"); mimeType == "application/vnd.oasis.opendocument.spreadsheet" {
		return mimeType
	}
	if mimeType := readZIPSmallFile(zr, "mimetype"); mimeType == "application/vnd.oasis.opendocument.text" {
		return mimeType
	}
	if mimeType := readZIPSmallFile(zr, "mimetype"); mimeType == "application/vnd.oasis.opendocument.presentation" {
		return mimeType
	}

	// OOXML spreadsheet family.
	if fileNames["xl/workbook.xml"] {
		if fileNames["xl/vbaProject.bin"] {
			return "application/vnd.ms-excel.sheet.macroEnabled.12"
		}
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	}
	if fileNames["xl/workbook.bin"] {
		return "application/vnd.ms-excel.sheet.binary.macroEnabled.12"
	}
	if fileNames["xl/addin.xml"] {
		return "application/vnd.ms-excel.addin.macroEnabled.12"
	}

	// OOXML word processing family.
	if fileNames["word/document.xml"] {
		if fileNames["word/vbaProject.bin"] {
			return "application/vnd.ms-word.document.macroEnabled.12"
		}
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	}
	if fileNames["word/template.xml"] {
		if fileNames["word/vbaProject.bin"] {
			return "application/vnd.ms-word.template.macroEnabled.12"
		}
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.template"
	}

	// OOXML presentation family.
	if fileNames["ppt/presentation.xml"] {
		if fileNames["ppt/vbaProject.bin"] {
			return "application/vnd.ms-powerpoint.presentation.macroEnabled.12"
		}
		return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	}

	// Apple iWork packages are zip-based containers with IWA files.
	if fileNames["Index/Document.iwa"] || hasPrefix("Index/") && hasPrefix("Metadata/") {
		if hasPrefix("Index/Tables/") || fileNames["Index/CalculationEngine.iwa"] {
			return "application/vnd.apple.numbers"
		}
		if hasPrefix("Index/SlideMasters/") || hasPrefix("Index/Slides/") {
			return "application/vnd.apple.keynote"
		}
		return "application/vnd.apple.pages"
	}
	return "application/zip"
}

func detectOLEBasedMIME(b []byte) string {
	switch {
	case bytes.Contains(b, []byte("Workbook")) || bytes.Contains(b, []byte("Book")):
		return "application/vnd.ms-excel"
	case bytes.Contains(b, []byte("WordDocument")):
		return "application/msword"
	case bytes.Contains(b, []byte("PowerPoint Document")):
		return "application/vnd.ms-powerpoint"
	default:
		return "application/x-ole-storage"
	}
}

func extractZIPMetadata(meta map[string][]string, b []byte) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		add(meta, "zip_valid", "false")
		return
	}
	add(meta, "zip_valid", "true")
	add(meta, "zip_entries", strconv.Itoa(len(zr.File)))

	var compressed uint64
	var uncompressed uint64
	for i, f := range zr.File {
		compressed += f.CompressedSize64
		uncompressed += f.UncompressedSize64
		if i < 10 {
			add(meta, "zip_entry_name", f.Name)
		}
	}
	add(meta, "zip_compressed_bytes", strconv.FormatUint(compressed, 10))
	add(meta, "zip_uncompressed_bytes", strconv.FormatUint(uncompressed, 10))
}

func extractGZIPMetadata(meta map[string][]string, b []byte) {
	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		add(meta, "gzip_valid", "false")
		return
	}
	defer gr.Close()

	add(meta, "gzip_valid", "true")
	add(meta, "gzip_name", gr.Name)
	add(meta, "gzip_comment", gr.Comment)
	if !gr.ModTime.IsZero() {
		add(meta, "gzip_mod_time", gr.ModTime.UTC().Format("2006-01-02T15:04:05Z"))
	}
}

func extractTARMetadata(meta map[string][]string, b []byte) {
	tr := tar.NewReader(bytes.NewReader(b))
	count := 0
	for count < 10 {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			add(meta, "tar_valid", "false")
			return
		}
		add(meta, "tar_entry_name", hdr.Name)
		count++
	}
	add(meta, "tar_valid", "true")
	add(meta, "tar_entries_sampled", strconv.Itoa(count))
}

func extractPDFMetadata(meta map[string][]string, b []byte) {
	header := sampleBytes(b, 64)
	if bytes.HasPrefix(header, []byte("%PDF-")) && len(header) >= 8 {
		add(meta, "pdf_version", strings.TrimSpace(string(header[5:8])))
	}

	// Heuristic indicators (not full PDF parser).
	lower := bytes.ToLower(sampleBytes(b, 1<<20))
	add(meta, "pdf_encrypted", strconv.FormatBool(bytes.Contains(lower, []byte("/encrypt"))))
	add(meta, "pdf_linearized", strconv.FormatBool(bytes.Contains(lower, []byte("/linearized"))))

	pageCount := len(regexp.MustCompile(`/type\s*/page\b`).FindAll(lower, -1))
	if pageCount > 0 {
		add(meta, "pdf_pages_approx", strconv.Itoa(pageCount))
	}
}

func extractOLEMetadata(meta map[string][]string, b []byte) {
	add(meta, "ole_valid", strconv.FormatBool(len(b) >= 8))
	if bytes.Contains(b, []byte("Workbook")) || bytes.Contains(b, []byte("Book")) {
		add(meta, "excel_legacy_possible", "true")
	}
	if bytes.Contains(b, []byte("WordDocument")) {
		add(meta, "word_legacy_possible", "true")
	}
	if bytes.Contains(b, []byte("PowerPoint Document")) {
		add(meta, "powerpoint_legacy_possible", "true")
	}
}

func looksLikeCSV(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > sniffBytes {
		sample = sample[:sniffBytes]
	}
	if bytes.ContainsRune(sample, '\x00') {
		return false
	}

	reader := csv.NewReader(bytes.NewReader(sample))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true

	var rowCount int
	var firstCols int
	for rowCount < 5 {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(record) < 2 {
			return false
		}
		if rowCount == 0 {
			firstCols = len(record)
		} else if len(record) != firstCols {
			return false
		}
		rowCount++
	}
	return rowCount >= 2
}

func looksLikeZIP(b []byte) bool {
	return len(b) >= 4 &&
		(bytes.Equal(b[:4], []byte{0x50, 0x4B, 0x03, 0x04}) ||
			bytes.Equal(b[:4], []byte{0x50, 0x4B, 0x05, 0x06}) ||
			bytes.Equal(b[:4], []byte{0x50, 0x4B, 0x07, 0x08}))
}

func looksLikeELF(b []byte) bool {
	return len(b) >= 4 && bytes.Equal(b[:4], []byte{0x7F, 'E', 'L', 'F'})
}

func looksLikePE(b []byte) bool {
	if len(b) < 0x40 || !bytes.Equal(b[:2], []byte("MZ")) {
		return false
	}
	peOffset := int(binary.LittleEndian.Uint32(b[0x3C:0x40]))
	if peOffset < 0 || peOffset+4 > len(b) {
		return false
	}
	return bytes.Equal(b[peOffset:peOffset+4], []byte("PE\x00\x00"))
}

func looksLikeDOSCOM(b []byte) bool {
	if len(b) == 0 || len(b) > 64*1024 || bytes.Equal(sampleBytes(b, 2), []byte("MZ")) {
		return false
	}
	if bytes.ContainsRune(sampleBytes(b, 256), '\x00') {
		return false
	}
	first := b[0]
	switch first {
	case 0xE9, 0xEB, 0xB8, 0xBA, 0x68, 0x6A:
		return true
	default:
		return false
	}
}

func looksLikeMachO(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	magic := b[:4]
	return bytes.Equal(magic, []byte{0xFE, 0xED, 0xFA, 0xCE}) ||
		bytes.Equal(magic, []byte{0xCE, 0xFA, 0xED, 0xFE}) ||
		bytes.Equal(magic, []byte{0xFE, 0xED, 0xFA, 0xCF}) ||
		bytes.Equal(magic, []byte{0xCF, 0xFA, 0xED, 0xFE}) ||
		bytes.Equal(magic, []byte{0xCA, 0xFE, 0xBA, 0xBE}) ||
		bytes.Equal(magic, []byte{0xBE, 0xBA, 0xFE, 0xCA}) ||
		bytes.Equal(magic, []byte{0xCA, 0xFE, 0xBA, 0xBF}) ||
		bytes.Equal(magic, []byte{0xBF, 0xBA, 0xFE, 0xCA})
}

func looksLikeDMG(b []byte) bool {
	_, ok := dmgTrailerOffset(b)
	return ok
}

func dmgTrailerOffset(b []byte) (int, bool) {
	// UDIF trailers start with "koly" and are aligned to 512-byte blocks near EOF.
	if len(b) < 512 {
		return 0, false
	}
	const searchWindow = 32 * 1024
	start := len(b) - searchWindow
	if start < 0 {
		start = 0
	}
	// Check alignment from the last full block backward.
	for i := len(b) - 512; i >= start; i -= 512 {
		if i < 0 || i+4 > len(b) {
			continue
		}
		if bytes.Equal(b[i:i+4], []byte("koly")) {
			return i, true
		}
	}
	return 0, false
}

func looksLikeTorrent(b []byte) bool {
	return len(b) >= 11 && bytes.HasPrefix(b, []byte("d8:announce"))
}

func looksLikeTAR(b []byte) bool {
	return len(b) > 262 && bytes.Equal(b[257:262], []byte("ustar"))
}

func isSVG(prefix []byte) bool {
	p := bytes.TrimLeft(prefix, " \t\r\n")
	if bytes.HasPrefix(p, []byte("<svg")) {
		return true
	}
	return bytes.HasPrefix(p, []byte("<?xml")) && bytes.Contains(p, []byte("<svg"))
}

func sampleBytes(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	return b[:max]
}

func detectShebangMIME(b []byte) (string, bool) {
	if len(b) < 2 || !bytes.HasPrefix(b, []byte("#!")) {
		return "", false
	}
	line := sampleBytes(b, 256)
	if idx := bytes.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	s := strings.ToLower(string(line))

	switch {
	case strings.Contains(s, "python"):
		return "text/x-python", true
	case strings.Contains(s, "node") || strings.Contains(s, "deno") || strings.Contains(s, "bun"):
		return "application/javascript", true
	case strings.Contains(s, "ruby"):
		return "application/x-ruby", true
	case strings.Contains(s, "php"):
		return "application/x-php", true
	case strings.Contains(s, "bash") || strings.Contains(s, "zsh") || strings.Contains(s, "sh"):
		return "text/x-shellscript", true
	default:
		return "text/x-script", true
	}
}

func readZIPSmallFile(zr *zip.Reader, name string) string {
	for _, f := range zr.File {
		if f.Name != name || f.UncompressedSize64 > 2048 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			continue
		}
		return strings.TrimSpace(string(data))
	}
	return ""
}

func add(meta map[string][]string, key string, values ...string) {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		meta[key] = append(meta[key], value)
	}
}

func extractExecutableMetadata(meta map[string][]string, b []byte, mime string) {
	add(meta, "executable", "true")

	switch mime {
	case "application/x-elf":
		if len(b) >= 20 {
			add(meta, "executable_format", "elf")
			switch b[4] {
			case 1:
				add(meta, "architecture_bits", "32")
			case 2:
				add(meta, "architecture_bits", "64")
			}
			if b[5] == 1 {
				add(meta, "endianness", "little")
			} else if b[5] == 2 {
				add(meta, "endianness", "big")
			}
		}
	case "application/vnd.microsoft.portable-executable":
		add(meta, "executable_format", "pe")
		if len(b) >= 0x40 {
			off := int(binary.LittleEndian.Uint32(b[0x3C:0x40]))
			if off >= 0 && off+6 <= len(b) && bytes.Equal(b[off:off+4], []byte("PE\x00\x00")) {
				machine := binary.LittleEndian.Uint16(b[off+4 : off+6])
				add(meta, "pe_machine", fmt.Sprintf("0x%04x", machine))
			}
		}
	case "application/x-msdos-program":
		add(meta, "executable_format", "dos-com")
	case "application/x-mach-binary":
		add(meta, "executable_format", "mach-o")
	}
}

func extractDMGMetadata(meta map[string][]string, b []byte) {
	off, ok := dmgTrailerOffset(b)
	add(meta, "dmg_valid", strconv.FormatBool(ok))
	if ok {
		add(meta, "dmg_trailer_signature", "koly")
		add(meta, "dmg_trailer_offset", strconv.Itoa(off))
		add(meta, "dmg_trailer_offset_from_end", strconv.Itoa(len(b)-off))
		if len(b)-off == 512 {
			add(meta, "dmg_trailer_at_standard_position", "true")
		} else {
			add(meta, "dmg_trailer_at_standard_position", "false")
		}
		add(meta, "dmg_note", "UDIF trailer detected; dmg appears structurally valid")
	} else {
		add(meta, "dmg_note", "UDIF trailer not found; file may be truncated or not a dmg")
	}
}
