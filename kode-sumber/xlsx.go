package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// tulisXLSX membuat file Excel satu lembar. Baris pertama jadi judul tebal.
func tulisXLSX(sheet string, rows [][]any) []byte {
	esc := func(s string) string { var b bytes.Buffer; xml.EscapeText(&b, []byte(s)); return b.String() }
	var s strings.Builder
	s.WriteString(`<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cols><col min="1" max="1" width="24" customWidth="1"/><col min="2" max="9" width="18" customWidth="1"/></cols><sheetData>`)
	for i, r := range rows {
		fmt.Fprintf(&s, `<row r="%d">`, i+1)
		for j, v := range r {
			ref, st := fmt.Sprintf("%c%d", 'A'+j, i+1), ""
			if i == 0 {
				st = ` s="1"`
			}
			switch v := v.(type) {
			case float64:
				fmt.Fprintf(&s, `<c r="%s"%s><v>%g</v></c>`, ref, st, v)
			default:
				fmt.Fprintf(&s, `<c r="%s"%s t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, ref, st, esc(fmt.Sprint(v)))
			}
		}
		s.WriteString(`</row>`)
	}
	s.WriteString(`</sheetData></worksheet>`)
	const h = `<?xml version="1.0" encoding="UTF-8"?>`
	files := [][2]string{
		{"[Content_Types].xml", h + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`},
		{"_rels/.rels", h + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", h + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="` + esc(sheet) + `" sheetId="1" r:id="rId1"/></sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", h + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`},
		{"xl/styles.xml", h + `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="2"><xf fontId="0"/><xf fontId="1" applyFont="1"/></cellXfs></styleSheet>`},
		{"xl/worksheets/sheet1.xml", s.String()},
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		w, _ := z.Create(f[0])
		io.WriteString(w, f[1])
	}
	z.Close()
	return b.Bytes()
}

// bacaXLSX mengambil isi lembar pertama sebagai teks.
func bacaXLSX(b []byte) ([][]string, error) {
	rusak := errors.New("File ini bukan Excel .xlsx yang bisa dibaca")
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, rusak
	}
	isi := func(n string, v any) error {
		f, err := z.Open(n)
		if err != nil {
			return err
		}
		defer f.Close()
		return xml.NewDecoder(io.LimitReader(f, 20<<20)).Decode(v)
	}
	type teks struct {
		T string   `xml:"t"`
		R []string `xml:"r>t"`
	}
	gabung := func(t teks) string { return t.T + strings.Join(t.R, "") }
	var ss struct {
		SI []teks `xml:"si"`
	}
	_ = isi("xl/sharedStrings.xml", &ss)
	name := "xl/worksheets/sheet1.xml"
	if _, err := z.Open(name); err != nil {
		for _, f := range z.File {
			if strings.HasPrefix(f.Name, "xl/worksheets/") && strings.HasSuffix(f.Name, ".xml") {
				name = f.Name
				break
			}
		}
	}
	var sh struct {
		Rows []struct {
			C []struct {
				R  string `xml:"r,attr"`
				T  string `xml:"t,attr"`
				V  string `xml:"v"`
				IS teks   `xml:"is"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if isi(name, &sh) != nil {
		return nil, rusak
	}
	var out [][]string
	for _, r := range sh.Rows {
		var row []string
		for i, c := range r.C {
			col := i
			if c.R != "" {
				col = 0
				for _, ch := range c.R {
					if ch < 'A' || ch > 'Z' {
						break
					}
					col = col*26 + int(ch-'A'+1)
				}
				col--
			}
			if col < 0 || col > 50 {
				continue
			}
			for len(row) <= col {
				row = append(row, "")
			}
			v := c.V
			switch c.T {
			case "s":
				var n int
				if _, e := fmt.Sscan(c.V, &n); e == nil && n >= 0 && n < len(ss.SI) {
					v = gabung(ss.SI[n])
				}
			case "inlineStr":
				v = gabung(c.IS)
			}
			row[col] = strings.TrimSpace(v)
		}
		out = append(out, row)
	}
	return out, nil
}
