package uicore

import (
	"image"
	"image/color"
	"math"
)

// Icon colours: the app icon, and the tray states.
var (
	IconBrand    = color.NRGBA{0x0F, 0x6C, 0xBD, 0xFF} // app icon
	IconEnforce  = color.NRGBA{0x10, 0x7C, 0x10, 0xFF} // running, something enforced
	IconReport   = color.NRGBA{0x0F, 0x6C, 0xBD, 0xFF} // running, report/off only
	IconDown     = color.NRGBA{0x73, 0x73, 0x73, 0xFF} // gateway not reachable
	IconAttn     = color.NRGBA{0xC4, 0x31, 0x1C, 0xFF} // reachable but unhappy (e.g. reload failed)
	iconInkWhite = color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}
)

// DrawIcon draws the pqcgate mark, a shield with a padlock, at size×size in
// the given colour. It's drawn from geometry (4×4 supersampled), so every
// size is crisp and no image files are needed.
func DrawIcon(size int, fill color.NRGBA) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 4
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var shield, ink int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					// Unit coordinates, 0..1 across the icon.
					x := (float64(px) + (float64(sx)+0.5)/ss) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/ss) / float64(size)
					if inShield(x, y) {
						shield++
						if inLock(x, y) {
							ink++
						}
					}
				}
			}
			if shield == 0 {
				continue
			}
			n := float64(ss * ss)
			a := float64(shield) / n
			t := 0.0
			if shield > 0 {
				t = float64(ink) / float64(shield)
			}
			mix := func(c1, c2 uint8) uint8 { return uint8(math.Round(float64(c1)*(1-t) + float64(c2)*t)) }
			img.SetNRGBA(px, py, color.NRGBA{mix(fill.R, iconInkWhite.R), mix(fill.G, iconInkWhite.G), mix(fill.B, iconInkWhite.B), uint8(math.Round(a * 255))})
		}
	}
	return img
}

// inShield: flat top with rounded corners, straight sides, then curving to a
// point at the bottom.
func inShield(x, y float64) bool {
	const l, r, top, mid, bot, rad = 0.12, 0.88, 0.05, 0.46, 0.97, 0.10
	if y < top || y > bot || x < l || x > r {
		return false
	}
	if y < top+rad && (x < l+rad || x > r-rad) { // rounded top corners
		cx := l + rad
		if x > r-rad {
			cx = r - rad
		}
		dx, dy := x-cx, y-(top+rad)
		return dx*dx+dy*dy <= rad*rad
	}
	if y <= mid {
		return true
	}
	// Lower part: the half-width narrows to a point at the bottom.
	t := (y - mid) / (bot - mid)
	half := (r - l) / 2 * math.Pow(1-t*t, 0.9) // pointed tip, smooth join
	return math.Abs(x-0.5) <= half
}

// inLock: a padlock body with a keyhole, and its shackle.
func inLock(x, y float64) bool {
	const bl, br, bt, bb = 0.33, 0.67, 0.42, 0.70
	if x >= bl && x <= br && y >= bt && y <= bb {
		// keyhole: a dot and a slot, cut out
		dx, dy := x-0.5, y-0.53
		if dx*dx+dy*dy <= 0.045*0.045 || (math.Abs(dx) <= 0.018 && y >= 0.53 && y <= 0.63) {
			return false
		}
		return true
	}
	// shackle: an arch (half annulus) above the body, with short legs
	const cx, cy, ro, ri = 0.5, 0.35, 0.13, 0.075
	dx, dy := x-cx, y-cy
	d := math.Sqrt(dx*dx + dy*dy)
	if y <= cy && d <= ro && d >= ri {
		return true
	}
	if y > cy && y < bt && (math.Abs(dx) >= ri && math.Abs(dx) <= ro) {
		return true
	}
	return false
}
