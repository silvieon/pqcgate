// Command winres writes the Windows resources of pqcgate-ui.exe as COFF
// objects (.syso) that the Go linker picks up: the application manifest
// (common controls v6, per-monitor DPI awareness, runs without elevation),
// the icon, and version information.
//
//	go run ./internal/tools/winres -version 0.2.0 -out cmd/pqcgate-ui
//
// It writes rsrc_windows_amd64.syso and rsrc_windows_arm64.syso. Only the
// standard library is used, so the build needs no outside tools.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/png"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/silvieon/pqcgate/internal/uicore"
)

const manifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="PQCGate.UI" version="%s" processorArchitecture="*"/>
  <description>PQC Gate</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
`

// Resource types and ids.
const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24
	langEnUS    = 0x0409
	// IconID is the group icon id; the UI loads it with NewIconFromResourceId.
	iconID = 1
)

type resource struct {
	typ, id uint16
	data    []byte
}

func main() {
	version := flag.String("version", "0.0.0", "version (e.g. 0.2.0-beta.3)")
	out := flag.String("out", ".", "output directory")
	flag.Parse()

	nums := fileVersion(*version)
	dotted := fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	res := []resource{{rtManifest, 1, []byte(fmt.Sprintf(manifest, dotted))}}
	res = append(res, icons()...)
	res = append(res, resource{rtVersion, 1, versionInfo(nums, *version)})

	for _, m := range []struct {
		arch    string
		machine uint16
		reloc   uint16 // ADDR32NB: an image-relative address
	}{{"amd64", 0x8664, 3}, {"arm64", 0xAA64, 2}, {"386", 0x14C, 7}} {
		p := filepath.Join(*out, "rsrc_windows_"+m.arch+".syso")
		if err := os.WriteFile(p, coff(res, m.machine, m.reloc), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", p)
	}
}

// fileVersion turns "0.2.0-beta.3" into 0.2.0.0 (prereleases count as 0).
func fileVersion(v string) [4]uint16 {
	var n [4]uint16
	core, _, _ := strings.Cut(v, "-")
	for i, s := range strings.SplitN(core, ".", 4) {
		x, _ := strconv.Atoi(s)
		n[i] = uint16(x)
	}
	return n
}

// --- icon --------------------------------------------------------------------

func icons() []resource {
	sizes := []int{16, 20, 24, 32, 40, 48, 64, 256}
	var out []resource
	var grp bytes.Buffer
	w := func(v any) { binary.Write(&grp, binary.LittleEndian, v) }
	w(uint16(0))
	w(uint16(1)) // icon
	w(uint16(len(sizes)))
	for i, s := range sizes {
		img := uicore.DrawIcon(s, uicore.IconBrand)
		var data []byte
		if s >= 256 {
			var b bytes.Buffer
			png.Encode(&b, img)
			data = b.Bytes()
		} else {
			data = dib(img)
		}
		id := uint16(i + 1)
		out = append(out, resource{rtIcon, id, data})
		dim := uint8(s)
		if s >= 256 {
			dim = 0
		}
		w(dim)
		w(dim)
		w(uint8(0)) // colours
		w(uint8(0))
		w(uint16(1))  // planes
		w(uint16(32)) // bits per pixel
		w(uint32(len(data)))
		w(id)
	}
	return append(out, resource{rtGroupIcon, iconID, grp.Bytes()})
}

// dib encodes a 32-bit icon image: BITMAPINFOHEADER (double height), BGRA
// rows bottom-up, then the 1-bit AND mask.
func dib(img *image.NRGBA) []byte {
	s := img.Bounds().Dx()
	var b bytes.Buffer
	w := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	w(uint32(40))
	w(int32(s))
	w(int32(2 * s))
	w(uint16(1))
	w(uint16(32))
	w(uint32(0)) // BI_RGB
	w(uint32(0))
	w(int32(0))
	w(int32(0))
	w(uint32(0))
	w(uint32(0))
	for y := s - 1; y >= 0; y-- {
		for x := 0; x < s; x++ {
			c := img.NRGBAAt(x, y)
			b.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	stride := ((s + 31) / 32) * 4
	for y := s - 1; y >= 0; y-- {
		row := make([]byte, stride)
		for x := 0; x < s; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}

// --- version info ------------------------------------------------------------

func u16z(s string) []byte {
	var b bytes.Buffer
	for _, r := range utf16.Encode([]rune(s)) {
		binary.Write(&b, binary.LittleEndian, r)
	}
	b.Write([]byte{0, 0})
	return b.Bytes()
}

func pad4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

// vnode is one VS_VERSIONINFO-style block: header, key, value, children,
// each aligned to 4 bytes from the start of the block.
func vnode(key string, value []byte, valueLen uint16, text bool, children ...[]byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0}) // wLength, filled in below
	binary.Write(&b, binary.LittleEndian, valueLen)
	typ := uint16(0)
	if text {
		typ = 1
	}
	binary.Write(&b, binary.LittleEndian, typ)
	b.Write(u16z(key))
	pad4(&b)
	b.Write(value)
	for _, c := range children {
		pad4(&b)
		b.Write(c)
	}
	out := b.Bytes()
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	return out
}

func versionInfo(n [4]uint16, full string) []byte {
	var fixed bytes.Buffer
	w := func(v uint32) { binary.Write(&fixed, binary.LittleEndian, v) }
	ms, ls := uint32(n[0])<<16|uint32(n[1]), uint32(n[2])<<16|uint32(n[3])
	w(0xFEEF04BD)
	w(0x00010000)
	w(ms)
	w(ls)
	w(ms)
	w(ls)
	w(0x3F)
	w(0)
	w(0x00040004) // VOS_NT_WINDOWS32
	w(1)          // VFT_APP
	w(0)
	w(0)
	w(0)

	strs := map[string]string{
		"CompanyName":      "pqcgate project",
		"FileDescription":  "PQC Gate",
		"FileVersion":      full,
		"InternalName":     "pqcgate-ui",
		"LegalCopyright":   "Apache License 2.0",
		"OriginalFilename": "pqcgate-ui.exe",
		"ProductName":      "PQC Gate",
		"ProductVersion":   full,
	}
	keys := make([]string, 0, len(strs))
	for k := range strs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var entries [][]byte
	for _, k := range keys {
		v := u16z(strs[k])
		entries = append(entries, vnode(k, v, uint16(len(v)/2), true))
	}
	table := vnode("040904B0", nil, 0, true, entries...)
	sfi := vnode("StringFileInfo", nil, 0, true, table)
	trans := make([]byte, 4)
	binary.LittleEndian.PutUint16(trans, langEnUS)
	binary.LittleEndian.PutUint16(trans[2:], 1200) // Unicode
	vfi := vnode("VarFileInfo", nil, 0, true, vnode("Translation", trans, 4, false))
	return vnode("VS_VERSION_INFO", fixed.Bytes(), uint16(fixed.Len()), false, sfi, vfi)
}

// --- COFF --------------------------------------------------------------------

// coff lays out a .rsrc section: the type -> id -> language directory tree,
// the data entries, then the data. Data entries hold image-relative
// addresses, so each gets a relocation against the section symbol.
func coff(res []resource, machine, relocType uint16) []byte {
	sort.Slice(res, func(i, j int) bool {
		if res[i].typ != res[j].typ {
			return res[i].typ < res[j].typ
		}
		return res[i].id < res[j].id
	})
	var types []uint16
	byType := map[uint16][]int{}
	for i, r := range res {
		if len(byType[r.typ]) == 0 {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], i)
	}

	const dirSize, entSize, dataEntSize = 16, 8, 16
	// Sizes of each level, to compute offsets up front.
	root := dirSize + entSize*len(types)
	level2 := 0
	for _, t := range types {
		level2 += dirSize + entSize*len(byType[t])
	}
	level3 := len(res) * (dirSize + entSize)
	dataEntries := root + level2 + level3
	dataStart := dataEntries + len(res)*dataEntSize

	var sec bytes.Buffer
	w := func(v any) { binary.Write(&sec, binary.LittleEndian, v) }
	dir := func(nIDs int) {
		w(uint32(0))
		w(uint32(0))
		w(uint16(0))
		w(uint16(0))
		w(uint16(0))
		w(uint16(nIDs))
	}
	const subdir uint32 = 0x80000000

	// Level 1: types.
	dir(len(types))
	off := root
	for _, t := range types {
		w(uint32(t))
		w(subdir | uint32(off))
		off += dirSize + entSize*len(byType[t])
	}
	// Level 2: ids per type.
	l3 := root + level2
	for _, t := range types {
		dir(len(byType[t]))
		for _, i := range byType[t] {
			w(uint32(res[i].id))
			w(subdir | uint32(l3+i*(dirSize+entSize)))
		}
	}
	// Level 3: one language per resource, pointing at its data entry.
	for i := range res {
		dir(1)
		w(uint32(langEnUS))
		w(uint32(dataEntries + i*dataEntSize))
	}
	// Data entries; OffsetToData is relocated.
	var relocs []uint32
	pos := dataStart
	for _, r := range res {
		relocs = append(relocs, uint32(sec.Len()))
		w(uint32(pos))
		w(uint32(len(r.data)))
		w(uint32(0))
		w(uint32(0))
		pos += (len(r.data) + 7) &^ 7
	}
	for _, r := range res {
		sec.Write(r.data)
		for sec.Len()%8 != 0 {
			sec.WriteByte(0)
		}
	}

	const fileHdr, secHdr = 20, 40
	rawPtr := fileHdr + secHdr
	relocPtr := rawPtr + sec.Len()
	symPtr := relocPtr + 10*len(relocs)

	var f bytes.Buffer
	fw := func(v any) { binary.Write(&f, binary.LittleEndian, v) }
	fw(machine)
	fw(uint16(1)) // sections
	fw(uint32(0)) // timestamp: reproducible
	fw(uint32(symPtr))
	fw(uint32(1)) // symbols
	fw(uint16(0)) // optional header
	fw(uint16(0)) // characteristics
	f.WriteString(".rsrc\x00\x00\x00")
	fw(uint32(0))
	fw(uint32(0))
	fw(uint32(sec.Len()))
	fw(uint32(rawPtr))
	fw(uint32(relocPtr))
	fw(uint32(0))
	fw(uint16(len(relocs)))
	fw(uint16(0))
	fw(uint32(0x40000040)) // initialized data, readable
	f.Write(sec.Bytes())
	for _, r := range relocs {
		fw(r)
		fw(uint32(0)) // symbol 0: the section
		fw(relocType)
	}
	f.WriteString(".rsrc\x00\x00\x00")
	fw(uint32(0))
	fw(uint16(1)) // section number
	fw(uint16(0))
	fw(uint8(3)) // IMAGE_SYM_CLASS_STATIC
	fw(uint8(0))
	fw(uint32(4)) // empty string table
	return f.Bytes()
}
