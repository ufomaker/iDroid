// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// The shared cache, prepared for a host that maps it itself. ikernel maps the cache at its
// unslid base (slide 0) and runs arm64e code with the pointer-authentication keys off, so a
// signed pointer is the plain pointer. This does once, in place, what the kernel and dyld
// would do at every boot:
//
//   - applies slide info v5 with slide 0: every chained rebase becomes the raw pointer
//     (regular: value_add + offset | high8 << 56; auth: value_add + offset, no signature);
//   - rewrites `mrs xN, tpidrro_el0` to `mov xN, x18` in executable mappings (Linux keeps
//     TPIDRRO_EL0 at zero; ikernel keeps the guest's thread pointer in x18, which Apple's
//     ABI leaves to the platform);
//   - rewrites the address-authentication instructions to their plain forms, and LDAPR to
//     LDAR for a host without RCpc (rewriteCode);
//   - and makes the code patches below.
//
// The rebases are not idempotent: a file is prepared once, from the firmware's own.

const (
	pageAttrNoRebase = 0xFFFF
	mrsTpidrroMask   = 0xFFFFFFE0
	mrsTpidrro       = 0xD53BD060
	movFromX18       = 0xAA1203E0
)

type codePatch struct {
	padCPU      bool   // CPU overlay target verified on the pad as well as the phone
	cpuSubcache string // when set, validate here and apply privately on the CPU only
	cpuApp      bool   // gate on the app's Metal device, not the window server's
	always      bool   // apply privately on iOS with or without a GPU (alwaysFile), with cpuSubcache
	phone       bool   // only on the known phone cache, plus the known pad if alsoPad
	alsoPad     bool   // the same target verified in padCacheUUID
	addr        uint64
	expect      []uint32
	words       []uint32
	sum         string // the SHA-256, in hex, of the bytes that words replaces
}

func branch(from, to uint64) uint32 { return 0x14000000 | uint32(((to-from)>>2)&0x3FFFFFF) }

// cbz64 is `cbz xN, to` at from (to within 1 MiB).
func cbz64(from uint64, n uint32, to uint64) uint32 {
	return 0xB4000000 | uint32(((to-from)>>2)&0x7FFFF)<<5 | n&0x1F
}

func adrpAdd(pc uint64, r uint32, addr uint64) (uint32, uint32) {
	d := uint32((addr >> 12) - (pc >> 12))
	return 0x90000000 | (d&3)<<29 | ((d>>2)&0x7ffff)<<5 | r,
		0x91000000 | uint32(addr&4095)<<10 | r<<5 | r
}

// Code patches, by unslid address (a patch already made is left; expect, where given, is
// what must be there otherwise, and so is what sum is of: the way to check the firmware's
// instructions without having them here). New ones go here; `fwprep cache -patch-only` adds them to
// a prepared cache.
var codePatches = []codePatch{
	// QuartzCore: no Metal device exists, so the window server composites in software.
	// CA::WindowServer::AccelServer::renderer() becomes a jump to Server::sw_renderer()
	// (the CPU renderer every server carries); render_update/render_surface take whatever
	// renderer() returns. (Where the GPU's host runs, ikernel undoes this at load:
	// kernel/loader.cpp.)
	{addr: 0x184301BB4, expect: []uint32{0xD503237F}, words: []uint32{branch(0x184301BB4, 0x1846713D8)}},
	// QuartzCore query_displays starts a five-second retry budget before
	// the first synchronous CASGetDisplays. At boot that call alone took
	// 30.6 s on a Pixel 6 and returned 0xfb294002 (server not ready).
	// chronod aborted before its first retry (#1847). Give the existing
	// retry loop 40 s: add x21, x19, x0, lsl #3 (start + 8 * five seconds).
	// The retry interval, success path and permanent errors stay the same.
	{addr: 0x1843D6800, sum: "8b3b581f56412ca9ec38b6012a149fedef4e60d9e607670a29d4c888a4babdca", words: []uint32{0x8B000E75}},
	// CAMetalContextCreate() waits 30 s for an IOAcceleratorES service: return NULL at once.
	{addr: 0x1846BA540, words: []uint32{0xD2800000, 0xD65F03C0}},
	// PencilKit: +[PKMetalResourceHandler sharedResourceHandlerWithDevice:] makes a handler
	// even for a nil device, and the handler's block then builds its compute pipelines from
	// functions a nil device never made: Metal aborts on "computeFunction must not be nil".
	// Without a GPU that is every app that shows PencilKit's canvas: opening a picture in
	// Files (Preview's markup) ends the app. The method is objc_direct: callers bl to it
	// with no selector, so x0 is the class and x1 the device (it retains x1, then
	// objc_opt_self's x0). Its pacibsp (a no-op with the keys off) becomes
	// cbz x1 to -[PKSelectionView editingInteractionConfiguration], whose body is
	// mov x0, #0; ret: no device, no handler. A device goes on as before, so where the GPU's
	// host runs nothing is put back.
	{addr: 0x1CADFADFC, expect: []uint32{0xD503237F}, words: []uint32{cbz64(0x1CADFADFC, 1, 0x1CAE33654)}},
	// CA::OGL::Context::push_surface asserts (ogl-context.cpp:1309) on a surface missing from
	// the context's lists; the software context's IOSurface wrapper never adds its surface
	// (the Metal one does), which ends backboardd at the app-to-home zoom. The not-found
	// branch adds it instead (mov x0, x21; mov x1, x20; bl Context::add_surface; b found).
	// Harmless where Metal runs: only a surface that used to assert goes this way.
	{addr: 0x18434F8C4, sum: "f783863af5fa4cb48aa0e3fcba49ef2d8018c10b258a43a90c3eccf467d8e7c6",
		words: []uint32{0xAA1503E0, 0xAA1403E1, 0x9402997F, branch(0x18434F8D0, 0x18434F8FC)}},
	// NeutrinoCore: -[NUDevice_iOS _newRendererWithOptions:error:] asserts "Software renderer
	// is unsupported" without a Metal device (SBRendererService: black wallpaper; widget
	// renderers). Its failing branch returns [[NUSoftwareRenderer alloc] initWithOptions:]
	// instead (a NURenderer over a software_renderer CIContext): adrp/ldr the class from the
	// superref at 0x1E16A4FF0, bl objc_alloc, mov x2, x19, bl initWithOptions:, b to the
	// Metal branch's tail.
	{addr: 0x1BFA6F470, sum: "ce774756cd4460c0715aaca6b741e78a0cf8531e26db1b27cf893ed8ec1a56c6",
		words: []uint32{0xB010E1A8, 0xF947F900, 0x941A8FDA, 0xAA1303E2, 0x94173010, branch(0x1BFA6F484, 0x1BFA6F44C)}},
	// CoreImage: -[CIContext initWithOptions:] without a Metal device falls back to the GL
	// context (nil on iOS 27): make it the CPU one (CI::SWContext) instead, and drop the nil
	// exit for "GLES 3 but no Metal".
	{addr: 0x1A59AD2A8, sum: "ea1794906f8138adfa4c443d8d0d618e1c5f49a2cbbfbe613433a9ff0e4beca6",
		words: []uint32{0x949AE3BA}}, // bl internalSWContextWithOptions:
	{addr: 0x1A59AD100, sum: "e6e0c83a03401f664e9075aeed341daf28fddc1292b8a5d2bb47827196dc7c65",
		words: []uint32{0xD503201F}}, // tbz -> nop
	// QuartzCore: what the window server tells the apps of its display. Bit 3 of its flags is
	// "extended colours", and CADisplay makes the gamut of it that UIKit's traits give: P3, or
	// sRGB. With the 8-bit framebuffer asked for (CAEnableDeepFramebuffer, data.go) the bit is
	// off, as it also chooses the framebuffer's format. But the display has the gamut
	// (HasExtendedColorDisplay; an iPad's too, whose cache has this QuartzCore at the same
	// addresses), and the firmware's pictures are thinned for it: 4,352 in 138 of iOS 27.2.1's
	// catalogues are there for P3 alone, and an app that asks for sRGB gets nil. Journal ends on
	// that as it opens. So the copy that is sent has the bit, and the server's own stays:
	// ldr x9, [x8, #688] (this word and the next in one); orr x9, x9, #8;
	// str x9, [x20, #8856]; nop.
	{addr: 0x1843DA054, sum: "8714623e3f17da9f3d6fa1091a8f07e2f3e8afef6ea551aee478ea6ac0fe2ecb",
		words: []uint32{0xF9415909, 0xB27D0129, 0xF9114E89, 0xD503201F}},
	// WebCore PlatformCALayer::contentsFormatForLayer: request standard
	// contents (mov w0, #1) for the software window server. With a P3 display
	// the web process otherwise paints b3a8 and w30r tiles that the software
	// compositor leaves blank even though links on the page work. Keep the
	// display gamut for UIKit assets and the GPU compositor's formats.
	{addr: 0x1A0687AC4, cpuSubcache: ".09", padCPU: true, sum: "3d086ff82ea1aca123d2ffba7a39a3b1fc80e502cc87552cc678999a2c44e7ec",
		words: []uint32{0x52800020}},
	// PosterBoard _imageForView: builds CARenderer options with a Metal command
	// queue. Without a device that queue is nil and NSDictionary raises (#1343).
	{addr: posterPC, cpuSubcache: ".36", sum: "b0231dcf2ed0a506533eed70b809c2644cbfa6f3719e1a3270c6dd7bf5f69915",
		words: posterSnapshot()},
	// _FBSSnapshot: request standard gamut (mov w2, #0 for
	// kCASnapshotFormatWideGamut), which it does not where the display has P3 (above). Neither
	// the software window server nor the GPU's gives a wide picture: the two-plane surface
	// ('b3a8') is left transparent, and PosterBoard keeps that as a wallpaper's preview. The
	// framebuffer has 8 bits a colour in any case.
	{addr: 0x1A88B49DC, phone: true, alsoPad: true, sum: "1e30ca8f9b771c2ac76d416391fe1abe6face628dbea9e76339411707d7e1252",
		words: []uint32{0x52800002}},
	// +[PUIImageOnDiskFormat defaultFormat]: use the framework's png
	// format. The software compositor cannot display ASTC snapshots.
	{addr: 0x1B409055C, cpuSubcache: ".13", sum: "bcd421e838a0c4da10dfe6fbc5722e0402ce81a3eac35dee0ded37210d008096",
		words: []uint32{branch(0x1B409055C, 0x1B40E8F5C)}},
	// PRSCodableImage: use UTTypePNG instead of UTTypeHEIC for a new bitmap.
	// HEVC encoding fails with -12782, leaving Settings with no image to decode: "Unable to
	// Save Wallpaper" from a photo, GPU or not. Same target in the iPad's cache.
	// adrp/add x8, UTTypePNG (0x1E0BDCCE0), before the existing load.
	{addr: 0x1C60B3DC0, cpuSubcache: ".17", always: true, padCPU: true, sum: "4eef8fc7e52ca4aff89ea1862559cc88a4908aee046a2c448b11deb7391ecec6",
		words: []uint32{0xB00D5948, 0x91338108}},
	// +[PFParallaxAssetResource saveImage:toURL:error:] (PhotosFormats): a poster made from a photo
	// archives its proxy image as HEIC, and HEVC encoding fails with -12782 here: "Unable to Save
	// Wallpaper". The function takes the HEIC type identifier from the framework's table of
	// constants and then uses it; the two words write the page and the offset of UTTypePNG
	// (0x1E0BDCCE0) into the same register in its place. The reader,
	// +newImageWithContentsOfURL:error:, makes its image source without a type. Same bytes in
	// the iPad's cache.
	{addr: 0x1B41A920C, cpuSubcache: ".13", always: true, padCPU: true, sum: "39e9f2c633039210f1a9ed75fe9b8232433a482b26be3fbf11b42dedd3c7b2a8",
		words: []uint32{0xF0165188, 0x91338108}},
	// PFFigEncodeCVPixelBufferToData and ...ToURL (PhotosFormats): the layer stack's matte and
	// background are encoded as HEIF with the 'hvc1' codec, which fails here (-12782, "Failed to
	// write layer stack"). Take the 'jpeg' codec constant (0x1E5AEA7A0, the one
	// PFFigJPEGDataFromImage uses) in place of 'hvc1' (0x1E5AEA800): add x8, x8, #0x7a0.
	{addr: 0x1B41B2820, cpuSubcache: ".13", always: true, padCPU: true, sum: "1239d82441fbff8dac609ced4f401f6f5aba694f4442a062fb46c0ca8a689db0",
		words: []uint32{0x911E8108}},
	{addr: 0x1B41B2640, cpuSubcache: ".13", always: true, padCPU: true, sum: "1239d82441fbff8dac609ced4f401f6f5aba694f4442a062fb46c0ca8a689db0",
		words: []uint32{0x911E8108}},
	// WeatherUI: WeatherConditionBackgroundModel.canShowAnimatedBackground
	// takes its disabled path. Weather keeps the gradient instead of submitting
	// a VFXLoadRequest. Removal requests still reach executeRequests: after
	// clearing pendingRequests, release the batch as for an empty queue.
	{addr: 0x204EF2CE0, cpuSubcache: ".28", cpuApp: true, sum: "c693e1a59039b59acf290d351674b8d49d6a2a0bd8383f90ef41b2c1e19295e6",
		words: []uint32{branch(0x204EF2CE0, 0x204EF2CF8)}},
	{addr: 0x204EB8A9C, cpuSubcache: ".28", cpuApp: true, sum: "6d2dac4a3f443bf3f00716095fc9b3f727c4d05a7c23a3dc9fb19eed7c73f78e",
		words: []uint32{branch(0x204EB8A9C, 0x204EB9110)}},
	// Even with no animation, Weather calls WeatherConditionBackgroundManager
	// pause at launch. Both play and pause force its lazy VFXScene, whose
	// ShaderCache passes the nil default Metal device to swift_getObjectType
	// (#1911). Use MicaBackgroundAnimation's non-VFX play. For pause, finish
	// synchronously: call the optional completion in x21 with its Swift
	// context (x19) in x20, then take the manager's usual return path.
	{addr: 0x2051E8F9C, cpuSubcache: ".28", cpuApp: true, sum: "b5b2271f7ac63bb3e8bda7bd86321f8f47e1f11565615786cc0eff39933d40fb",
		words: []uint32{branch(0x2051E8F9C, 0x2051EC290)}},
	{addr: 0x2051E9018, cpuSubcache: ".28", cpuApp: true, sum: "a20231b72d9e2596f8afb88225d3536fefd9c5d03073462ebd9d91c488213c55",
		words: []uint32{cbz64(0x2051E9018, 21, 0x2051E9050), 0xAA1303F4, 0xD63F02A0, branch(0x2051E9024, 0x2051E9050)}},
	// ChronoServices IconStore: HEVC encoding fails with -12782, leaving
	// chronod with empty temporary files to discard on every boot. Take
	// the PNG case for both the cache URL and the ImageIO destination.
	{addr: 0x18BFF7CAC, phone: true, sum: "149d00acb1a8ab810e3dc36ee798d2d806179a6107fb48c3524cada2f352decd",
		words: []uint32{branch(0x18BFF7CAC, 0x18BFF7D00)}},
	{addr: 0x18C07A738, phone: true, sum: "081d2d7226185a2c2cae462a82d5197c19ab6977f7db695a0c81d46897c05a09",
		words: []uint32{branch(0x18C07A738, 0x18C07A774)}},
	// SpringBoard (24B156): SBCreateSnapshotBelowWindowWithOptions puts
	// window.screen.displayConfiguration.name in its options. If there's no
	// name, the dictionary raises during the switcher's crossfade (#1811).
	// Return no image, as on buffer allocation failure, rather than guessing
	// which display to capture. The two sites are in the same subcache, so
	// applyCodePatches checks both before changing either.
	// Pair the stores of the first two keys and values (fp = sp + 0x3b0).
	// Load the display name and origin X keys from the same page in x11
	// and store them together, freeing four words after the name lookup.
	{addr: 0x227045778, phone: true, sum: "10c5a6548d1cbed0baaabd082601433c29beefa4e181d83cc31d2b08ef050d87",
		words: []uint32{0xA925ABA8, 0xA928DBA9, 0xF02087EB, 0xF945E16C,
			0xF946156D, 0xF940018C, 0xF94001AD, 0xA926B7AC}},
	// cbnz x25, continue; release the display configuration in x23,
	// clear x23 (the result) and join the tail that releases the surface in x22.
	{addr: 0x2270457B8, phone: true, sum: "e26ea49c68fc940479701a30b6461dce4be53b016e1445afb0df5e47c2106f55",
		words: []uint32{0xB5000099, branch(0x2270457BC, 0x22813F3C0) | 0x80000000,
			0xAA1F03F7, branch(0x2270457C4, 0x227045888)}},
	// SpringBoardHome's App Library normally uses Spotlight, whose
	// indexers are disabled in launchd.go. In _setupLibrary load the
	// SBHIconLibraryPredicateQueryEngine class from the 24B156 ObjC
	// class list (0x1E181BD08) to search the icon model locally.
	{addr: 0x1C5B15168, phone: true, sum: "b0c79a243ffeb5d6ee97e482931b92dfe3b5e0f526decef9d8d7066d70e32da5",
		words: []uint32{0xD00DE828, 0xF9468500}},
	{addr: layeredIconPC, phone: true, sum: "cbd3a71db7e0779fa7444a14bd29b2471c807d579adf0220b5f9013ff69ca85d",
		words: layeredIconCache()},
	// CMCapture (24B156): cameracaptured unconditionally calls FigCapturePreloadShaders on
	// startup, whose background block invokes PrewarmThreadSafeSBPs to dlopen Apple-ISP
	// VideoProcessor bundles (VIS, NRF, SDOF, Disparity, SmartStyle, CMImaging) and compile
	// thousands of unused compute pipelines through gpu-host during boot. Skip the call
	// (nop) while keeping the rest of the block so sDeferredShaderCacheCopySemaphore and
	// gShaderPreloadingCompleted still finish cleanly; shaders Camera2 actually uses compile
	// lazily when Camera opens.
	{addr: 0x1B0929CE8, phone: true, sum: "0c5825e6a2d28ff5a0950f788d54e955d6352bf5541c68fdc7a337a6100639c0",
		words: []uint32{0xD503201F}},
}

const posterPC = 0x222D56470

// 24B156 PBFHomeScreenPreviewImageBuilder holds the view in x24, its scale in
// d8 and its pixel dimensions in d9/d10. Draw its layer into a UIKit bitmap
// at that scale. Hand the retained UIImage in x28 to the usual return path.
// API names and calling conventions from UIKit, QuartzCore and the arm64 ABI.
func posterSnapshot() []uint32 {
	var w []uint32
	pc := func() uint64 { return posterPC + 4*uint64(len(w)) }
	emit := func(words ...uint32) { w = append(w, words...) }
	addr := func(r uint32, a uint64) { emit(adrpAdd(pc(), r, a)) }
	call := func(a uint64) {
		if delta := int64(a - pc()); delta >= -1<<27 && delta < 1<<27 {
			emit(branch(pc(), a) | 0x80000000)
		} else {
			addr(16, a)
			emit(0xd63f0200) // blr x16
		}
	}
	emit(0x1E681920, 0x1E681941, 0x1E604102, 0x52800000) // d9/d8, d10/d8, d8, NO
	call(0x184AE2858)                                    // UIGraphicsBeginImageContextWithOptions
	call(0x1847FD4B8)                                    // UIGraphicsGetCurrentContext
	emit(0xAA0003F3, 0xAA1803E0)                         // save context, view
	call(0x228006900)                                    // layer
	emit(0xAA1303E2)
	addr(1, 0x1F54430A6) // renderInContext:
	call(0x228000800)    // objc_msgSend
	call(0x184AE2860)    // UIGraphicsGetImageFromCurrentImageContext
	call(0x22813F330)    // objc_claimAutoreleasedReturnValue
	emit(0xAA0003FC)
	call(0x1849505FC) // UIGraphicsEndImageContext
	call(0x22813F3D0) // objc_release_x24
	emit(branch(pc(), 0x222D566B4))
	return w
}

const layeredIconPC = 0x1C2059ED8

// 24B156 ISShouldSkipCacheForIcon normally excludes all ISLayeredIcon
// images. The calendar includes the rendered date in its cache key and
// the clock hands are drawn separately. Keep the existing exclusions for
// Siri and other layered icons. Class, selector and type names are from
// the iPhone cache's Objective-C metadata and constant strings.
func layeredIconCache() []uint32 {
	var w []uint32
	pc := func() uint64 { return layeredIconPC + 4*uint64(len(w)) }
	emit := func(words ...uint32) { w = append(w, words...) }
	call := func(a uint64) { emit(branch(pc(), a) | 0x80000000) }

	emit(0xAA1303E0)                                   // x19 holds the icon
	call(0x1C81195B0)                                  // objc_opt_class
	emit(adrpAdd(pc(), 8, 0x1EE7F8470))                // ISLayeredIcon
	emit(0xEB08001F)                                   // cmp x0, x8
	emit(0x54000001 | uint32((0x1C2059F38-pc())/4)<<5) // b.ne: use cache
	emit(0xAA1303E0)
	emit(adrpAdd(pc(), 1, 0x1F62AE070)) // typeIdentifier
	call(0x1C8000800)                   // objc_msgSend
	call(0x1C81194C0)                   // objc_claimAutoreleasedReturnValue
	emit(0xAA0003F4)                    // x20 is released by the existing tail
	emit(cbz64(pc(), 20, 0x1C2059F40))  // no type: skip cache
	emit(adrpAdd(pc(), 2, 0x1E6F8A180)) // com.apple.application-icon.clock.base
	call(0x1C80023B0)                   // compare:
	emit(cbz64(pc(), 0, 0x1C2059F2C))   // equal: skip the second comparison
	emit(0xAA1403E0)
	emit(adrpAdd(pc(), 2, 0x1E8640E68)) // com.apple.application-icon.calendar.base
	call(0x1C80023B0)
	emit(0xF100001F, 0x1A9F07F5) // cmp x0, #0; cset w21, ne
	emit(branch(pc(), 0x1C2059F44))
	return w
}

var le = binary.LittleEndian

type mapping struct {
	addr, size, foff, sfoff, sfsize uint64
	initp                           uint32
}

// mappingTable is a cache's mapping table: count entries of entrySize bytes at off.
// The header's fields are the file's, so the table must be in the file to be read.
func mappingTable(b []byte, offPos, countPos, entrySize int) (uint32, uint32, error) {
	if len(b) < countPos+4 {
		return 0, 0, fmt.Errorf("cache header is too short")
	}
	off, count := le.Uint32(b[offPos:]), le.Uint32(b[countPos:])
	if uint64(off)+uint64(count)*uint64(entrySize) > uint64(len(b)) {
		return 0, 0, fmt.Errorf("mapping table out of range: %d entries at %#x in %d bytes", count, off, len(b))
	}
	return off, count, nil
}

// inFile says whether a mapping's contents and slide info are in the cache file b.
func (m mapping) inFile(b []byte) bool {
	return m.foff <= uint64(len(b)) && m.size <= uint64(len(b))-m.foff &&
		(m.sfsize == 0 || (m.sfoff <= uint64(len(b)) && m.sfsize <= uint64(len(b))-m.sfoff))
}

func slideMappings(b []byte) ([]mapping, error) {
	off, count, err := mappingTable(b, 0x138, 0x13c, 56)
	if err != nil || off == 0 {
		return nil, err
	}
	var out []mapping
	for i := uint32(0); i < count; i++ {
		p := b[off+i*56:]
		m := mapping{addr: le.Uint64(p), size: le.Uint64(p[8:]), foff: le.Uint64(p[16:]),
			sfoff: le.Uint64(p[24:]), sfsize: le.Uint64(p[32:]), initp: le.Uint32(p[52:])}
		if !m.inFile(b) {
			return nil, fmt.Errorf("cache mapping %d (at %#x) is out of range", i, m.addr)
		}
		out = append(out, m)
	}
	return out, nil
}

func plainMappings(b []byte) ([]mapping, error) {
	off, count, err := mappingTable(b, 0x10, 0x14, 32)
	if err != nil {
		return nil, err
	}
	var out []mapping
	for i := uint32(0); i < count; i++ {
		p := b[off+i*32:]
		m := mapping{addr: le.Uint64(p), size: le.Uint64(p[8:]), foff: le.Uint64(p[16:]), initp: le.Uint32(p[28:])}
		if !m.inFile(b) {
			return nil, fmt.Errorf("cache mapping %d (at %#x) is out of range", i, m.addr)
		}
		out = append(out, m)
	}
	return out, nil
}

func applySlideV5(b []byte, m mapping) (int, error) {
	if m.sfoff > uint64(len(b)) {
		return 0, fmt.Errorf("slide info out of range (mapping at %#x)", m.addr)
	}
	s := b[m.sfoff:]
	if len(s) < 24 {
		return 0, fmt.Errorf("short slide info (mapping at %#x)", m.addr)
	}
	version, pageSize, count := le.Uint32(s), le.Uint32(s[4:]), le.Uint32(s[8:])
	if version != 5 {
		return 0, fmt.Errorf("slide info v%d not handled (mapping at %#x)", version, m.addr)
	}
	if uint64(count)*2+24 > uint64(len(s)) {
		return 0, fmt.Errorf("slide info page table out of range (mapping at %#x)", m.addr)
	}
	valueAdd := le.Uint64(s[16:])
	fixed := 0
	for page := uint32(0); page < count; page++ {
		start := le.Uint16(s[24+page*2:])
		if start == pageAttrNoRebase {
			continue
		}
		loc := m.foff + uint64(page)*uint64(pageSize) + uint64(start)
		for {
			if loc > uint64(len(b)) || uint64(len(b))-loc < 8 {
				return fixed, fmt.Errorf("rebase chain out of range (mapping at %#x)", m.addr)
			}
			raw := le.Uint64(b[loc:])
			offset := raw & (1<<34 - 1)
			next := (raw >> 52) & 0x7FF
			var value uint64
			if raw>>63 != 0 {
				value = valueAdd + offset
			} else {
				value = (valueAdd + offset) | ((raw>>34)&0xFF)<<56
			}
			le.PutUint64(b[loc:], value)
			fixed++
			if next == 0 {
				break
			}
			loc += next * 8
		}
	}
	return fixed, nil
}

func rewriteTpidrro(b []byte, m mapping) int {
	n := 0
	for off := m.foff; off+4 <= m.foff+m.size; off += 4 {
		if w := le.Uint32(b[off:]); w&mrsTpidrroMask == mrsTpidrro {
			le.PutUint32(b[off:], movFromX18|(w&0x1F))
			n++
		}
	}
	return n
}

// With the address keys off (ikernel turns them off on a host that has them) an
// authenticated branch is the plain branch, a PAC/AUT leaves its register alone and LDRAA
// is a load from the unsigned address. A host without PAuth traps on each of them (ikernel
// then does it in software: kernel/isa_compat.cpp), and the cache has some 34 million of
// them, one in most functions' return: so they become their plain forms here, on every
// host. XPACD becomes a NOP too: the data pointers it strips were never signed (a canonical
// user address has nothing where the signature would be), and dyld4 strips one in each
// step of its loader lists (AuthenticatedValue). PACGA (a keyed hash: there is no plain
// form, and the key is ikernel's, drawn at each boot: ikernel rewrites a PACGA that traps
// to a branch into a stub of its own, docs/pacga.md), LDRAA whose offset no LDR takes and
// FJCVTZS are left; so is code outside the cache (dyld itself, the programs).
// Two more are rewritten only for a host without PAuth (Options.NoPauth), where each is a
// trap and ikernel does in software exactly what the plain form does; a host with PAuth
// runs them as they are. XPACI becomes a NOP: the compiler strips a code pointer to check
// it before a tail call. And the stubs between the images lose their BRAA (rewriteStubs).
// LDAPR (RCpc, Armv8.3) becomes LDAR, whose ordering is stronger, only for a host without
// RCpc (Options.Ldar): on one that has it LDAR would be the slower. The cache has some
// 166,000 of them.
// A host without LSE2 (Options.NoLse2) gets one check in each copy of objc_msgSend: see
// emptySlotCheck.
// PACGA is what the libraries check their own data with (libobjc's method caches,
// CoreFoundation's objects): one function stores the code, another makes it again from the same
// values and traps where it differs. How a processor computes it is its own affair, and the core
// types of some chips do not agree on it (pacga_linux_arm64.go): a thread that went on on another
// core found its data damaged. For such a host alone (Options.SoftPacga) it becomes a UDF, which
// no core runs and whose number names its registers: ikernel computes the code, with a key of its
// own, as it does where the processor has no PACGA (kernel/isa_compat.cpp).
// Only instruction sections are looked at: the cache's executable mappings also hold
// strings and constants, which a pattern of 19 fixed bits would match now and then.
const (
	machMagic64    = 0xFEEDFACF
	cpuTypeArm64   = 0x0100000C
	lcSegment64    = 0x19
	lcIDDylib      = 0xD
	sectInstrPure  = 0x80000000
	sectInstrSome  = 0x00000400
	insnNop        = 0xD503201F
	insnRet        = 0xD65F03C0
	insnRetaa      = 0xD65F0BFF
	insnRetab      = 0xD65F0FFF
	insnBr         = 0xD61F0000 // BLR: | 1<<21
	authBranchMask = 0xFFDFF800
	authBranchReg  = 0xD71F0800 // BRAA/BRAB/BLRAA/BLRAB Xn, Xm
	authBranchZero = 0xD61F0800 // BRAAZ/BRABZ/BLRAAZ/BLRABZ Xn (Rm = 31)
	pacAutMask     = 0xFFFFE000
	pacAut         = 0xDAC10000 // PACIA..AUTDB Xd, Xn
	pacAutZero     = 0xDAC12000 // PACIZA..AUTDZB Xd (Rn = 31)
	xpacdMask      = 0xFFFFFFE0
	xpacd          = 0xDAC147E0 // XPACD Xd
	xpaci          = 0xDAC143E0 // XPACI Xd
	stubLoad       = 0xF9400230 // LDR X16, [X17]
	stubBranch     = 0xD71F0A11 // BRAA X16, X17
	ldraaMask      = 0xFF200400
	ldraa          = 0xF8200400 // LDRAA/LDRAB Xt, [Xn, #imm]{!}
	ldrUnsignedOff = 0xF9400000 // LDR Xt, [Xn, #imm12*8]
	ldurUnscaled   = 0xF8400000 // LDUR Xt, [Xn, #imm9]
	ldrPreIndex    = 0xF8400C00 // LDR Xt, [Xn, #imm9]!
	ldaprMask      = 0x3FFFFC00
	ldapr          = 0x38BFC000 // LDAPR{B,H} Wt/Xt, [Xn] (size in bits 31:30)
	ldar           = 0x08DFFC00 // LDAR{B,H} Wt/Xt, [Xn]
	bucketLoad     = 0xA8FF25B1 // LDP X17, X9, [X13], #-16
	bucketCompare  = 0xEB01013F // CMP X9, X1
	bucketSign     = 0xCA01014A // EOR X10, X10, X1
	branchCondMask = 0xFF00001F
	branchNE       = 0x54000001 // B.NE label
	cbzX9          = 0xB4000009 // CBZ X9, label
	pacgaMask      = 0xFFE0FC00
	pacga          = 0x9AC03000 // PACGA Xd, Xn, Xm|SP
	udfPacga       = 0x00008000 // UDF #(1<<15 | m<<10 | n<<5 | d): PACGA for ikernel to do
)

// emptySlotCheck is what the word at off becomes on a host without LSE2, or 0 where it stays.
// A method cache's entry is 16 bytes, the method's address and its selector. libobjc fills an
// empty one with a single STP, and objc_msgSend and its kin read it with a single LDP, with no
// lock: that needs the 16 bytes to be seen whole, which only LSE2 (Armv8.4) promises. Without
// it the new selector can be read with the old address, 0, and the call jumps there.
//
//	    ldp  x17, x9, [x13], #-16
//	    cmp  x9, x1
//	    b.ne next
//	hit: eor x10, x10, x1    <- becomes cbz x17, miss
//	    ...
//	next: cbz x9, miss
//
// The EOR is the first half of the value that checks the address's signature. Those checks are
// in their plain forms (plainPauth), so nothing uses it. The function's second loop branches
// back to hit, so one check does for both. An address read with no selector goes to miss as it
// is, and _cache_getImp has such a check of its own. start and end are the section's.
func emptySlotCheck(b []byte, off, start, end uint64) uint32 {
	if le.Uint32(b[off:]) != bucketSign || off < start+12 ||
		le.Uint32(b[off-12:]) != bucketLoad || le.Uint32(b[off-8:]) != bucketCompare {
		return 0
	}
	target := func(at uint64, w uint32) uint64 { return at + uint64(int64(int32(w<<8)>>13)*4) } // imm19
	bne := le.Uint32(b[off-4:])
	if bne&branchCondMask != branchNE {
		return 0
	}
	next := target(off-4, bne)
	if next < start || next+4 > end {
		return 0
	}
	cbz := le.Uint32(b[next:])
	if cbz&branchCondMask != cbzX9 {
		return 0
	}
	return cbz64(off, 17, target(next, cbz))
}

// plainLdapr is LDAPR's LDAR, or 0 where w is no LDAPR.
func plainLdapr(w uint32) uint32 {
	if w&ldaprMask != ldapr {
		return 0
	}
	return ldar | w&0xC00003FF
}

// softPacga is the UDF that stands for w, or 0 where w is no PACGA.
func softPacga(w uint32) uint32 {
	if w&pacgaMask != pacga {
		return 0
	}
	return udfPacga | (w>>16&0x1F)<<10 | w&0x3FF
}

// plainPauth is w's plain form, or 0 where w is none of the rewritten ones.
func plainPauth(w uint32) uint32 {
	switch {
	case w == insnRetaa || w == insnRetab:
		return insnRet
	case w&authBranchMask == authBranchReg,
		w&authBranchMask == authBranchZero && w&0x1F == 0x1F:
		return insnBr | w&(1<<21) | w&(0x1F<<5)
	case w&pacAutMask == pacAut,
		w&pacAutMask == pacAutZero && (w>>5)&0x1F == 0x1F,
		w&xpacdMask == xpacd:
		return insnNop
	case w&ldraaMask == ldraa:
		rn, rt := (w>>5)&0x1F, w&0x1F
		off := (int32((w>>12)&0x1FF) - int32((w>>13)&0x200)) * 8 // S:imm9, signed, in bytes
		switch {
		case w&(1<<11) != 0: // pre-index, written back
			if rn == rt || off < -256 || off > 255 {
				return 0
			}
			return ldrPreIndex | uint32(off)&0x1FF<<12 | rn<<5 | rt
		case off >= 0:
			return ldrUnsignedOff | uint32(off/8)<<10 | rn<<5 | rt
		case off >= -256:
			return ldurUnscaled | uint32(off)&0x1FF<<12 | rn<<5 | rt
		}
	}
	return 0
}

// Images whose code checks itself: corecrypto's FIPS self-test at start-up hashes its own
// __TEXT and fails on any change to it (launchd then stops the boot).
var codeKeep = map[string]bool{"/usr/lib/system/libcorecrypto.dylib": true}

// rewriteStubs rewrites the stubs of an executable mapping that holds no image. A call
// from one image to another goes through a stub, which loads the target from the caller's
// __auth_got and ends in BRAA X16, X17; the cache moves the stubs out of the images into
// mappings of their own, with no Mach-O header and so no section to tell code from data.
// Only the stub's last two instructions together are matched (64 fixed bits).
func rewriteStubs(b []byte, m mapping) int {
	n := 0
	for off, end := m.foff, m.foff+m.size; off+8 <= end; off += 4 {
		if le.Uint32(b[off:]) == stubLoad && le.Uint32(b[off+4:]) == stubBranch {
			le.PutUint32(b[off+4:], plainPauth(stubBranch))
			n++
		}
	}
	return n
}

// rewriteCode rewrites the instruction sections of the images whose Mach-O header lies in
// the executable mapping m (an image's __TEXT, header first, is in one mapping), and for
// a host without PAuth the stubs of a mapping without any.
func rewriteCode(b []byte, m mapping, o Options) int {
	n, images := 0, 0
	end := m.foff + m.size
	for h := m.foff; h+32 <= end; h += 0x1000 {
		if le.Uint32(b[h:]) == machMagic64 && le.Uint32(b[h+4:]) == cpuTypeArm64 {
			images++
			n += rewriteImage(b, m, h, o)
		}
	}
	if images == 0 && o.NoPauth {
		n += rewriteStubs(b, m)
	}
	return n
}

// rewriteImage rewrites the instruction sections, as far as they lie in m, of the image whose
// Mach-O header is at h in the file.
func rewriteImage(b []byte, m mapping, h uint64, o Options) int {
	n, end := 0, m.foff+m.size
	ncmds, cmdsEnd := le.Uint32(b[h+16:]), h+32+uint64(le.Uint32(b[h+20:]))
	if cmdsEnd > end {
		return 0
	}
	// The load commands: (offset, cmd, size) of each that fits.
	var cmds [][3]uint64
	for i, lc := uint32(0), h+32; i < ncmds && lc+8 <= cmdsEnd; i++ {
		cmd, size := le.Uint32(b[lc:]), uint64(le.Uint32(b[lc+4:]))
		if size < 8 || lc+size > cmdsEnd {
			break
		}
		cmds = append(cmds, [3]uint64{lc, uint64(cmd), size})
		lc += size
	}
	if codeKeep[installName(b, cmds)] {
		return 0
	}
	for _, c := range cmds {
		lc, size := c[0], c[2]
		if c[1] != lcSegment64 || size < 72 {
			continue
		}
		nsects := uint64(le.Uint32(b[lc+64:]))
		for s := lc + 72; s+80 <= lc+size && nsects > 0; s, nsects = s+80, nsects-1 {
			addr, ssize, flags := le.Uint64(b[s+32:]), le.Uint64(b[s+40:]), le.Uint32(b[s+64:])
			if flags&(sectInstrPure|sectInstrSome) == 0 || addr < m.addr || addr+ssize > m.addr+m.size {
				continue
			}
			from := m.foff + addr - m.addr
			for off := from; off+4 <= from+ssize; off += 4 {
				w := le.Uint32(b[off:])
				p := plainPauth(w)
				if p == 0 && o.NoPauth && w&xpacdMask == xpaci {
					p = insnNop
				}
				if p == 0 && o.Ldar {
					p = plainLdapr(w)
				}
				if p == 0 && o.NoLse2 {
					p = emptySlotCheck(b, off, from, from+ssize)
				}
				if p == 0 && o.SoftPacga {
					p = softPacga(w)
				}
				if p != 0 {
					le.PutUint32(b[off:], p)
					n++
				}
			}
		}
	}
	return n
}

// installName is the image's LC_ID_DYLIB name, or "".
func installName(b []byte, cmds [][3]uint64) string {
	for _, c := range cmds {
		lc, size := c[0], c[2]
		if c[1] != lcIDDylib || size < 24 {
			continue
		}
		at := uint64(le.Uint32(b[lc+8:]))
		if at >= size {
			return ""
		}
		name := b[lc+at : lc+size]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		return string(name)
	}
	return ""
}

// The same two patches for the QuartzCore of watchOS 27.2 (24S118, Watch7,1). The words this
// list replaces are kept beside the cache (restoreFile), and ikernel puts them back at load
// where the GPU's host runs (kernel/loader.cpp).
var watchCodePatches = []codePatch{
	// The window server's two (windowServerPatches below counts them).
	{addr: 0x183ACA964, expect: []uint32{0xD503237F}, words: []uint32{branch(0x183ACA964, 0x183DB7730)}},
	{addr: 0x183E08B14, words: []uint32{0xD2800000, 0xD65F03C0}},
	// NanoTimeKit: without a Metal device every face is unavailable (NTKFaceStyleIsAvailable
	// asks NTKGPUIsEnabled first), and the face gallery's loading is not written for that: a
	// bundle's default face is nil, an array is made of its options, and ClockFace ends on
	// the exception, again at each start, a few seconds apart, so the face flickers. The block
	// that loads one bundle's gallery faces (-[NTKFacesBundleArrayGalleryCollection
	// loadFaces]'s) returns at once: the gallery is empty where no face could be added
	// anyway.
	{addr: 0x1C3C03CFC, expect: []uint32{0xD503237F}, words: []uint32{0xD65F03C0}},
}

// macOS 27.2.1 (26B131, MacBookAir10,1): libsystem_malloc's xzone pointer-range reservation
// probes a fixed 40-bit address (0x7180000000 + 24 GiB), where 39-bit Android hosts map
// Bionic/linker64/stack, so fixed mach_vm_map returns KERN_NO_SPACE (3). Clearing the
// strict-abort flag lets libmalloc take its built-in fallback cleanly. Unlike
// watchCodePatches, this patch is required with and without a GPU and is never restored.
var macCodePatches = []codePatch{
	{addr: 0x181E8C00C, expect: []uint32{0x39556108}, words: []uint32{0x52800008}},
}

// The patches of the caches that have their own, by the UUID in the main file's header;
// every other cache gets codePatches, which fail on a cache they were not made for.
var patchesByCache = map[string][]codePatch{
	"5d2c3c24243038ad87c8de1e45cab89c": watchCodePatches,
	"c208f2eb29b03d9eba5645fd90e37b16": macCodePatches,
}

// Caches whose own patches are CPU-only GPU disables that ikernel restores when a GPU is
// present (via idroid-restore / idroid-restore-apps).
var restoreForGPUByCache = map[string]bool{
	"5d2c3c24243038ad87c8de1e45cab89c": true,
}

// selectCodePatches chooses the patches for the cache in dir, for the calls that follow.
func selectCodePatches(dir string) {
	activePatches = nil // those for the iPhone's cache alone only once it is known to be that
	for _, p := range codePatches {
		if !p.phone {
			activePatches = append(activePatches, p)
		}
	}
	replaced.Lock()
	replaced.uuid, replaced.words = "", map[uint64]uint32{}
	replaced.Unlock()
	f, err := os.Open(filepath.Join(dir, "dyld_shared_cache_arm64e"))
	if err != nil {
		return
	}
	defer f.Close()
	uuid := make([]byte, 16)
	if _, err := f.ReadAt(uuid, 0x58); err != nil {
		return
	}
	id := fmt.Sprintf("%x", uuid)
	if id == phoneCacheUUID {
		activePatches = codePatches
	} else if id == padCacheUUID {
		for _, p := range codePatches {
			if p.phone && p.alsoPad {
				activePatches = append(activePatches, p)
			}
		}
	}
	if p, ok := patchesByCache[id]; ok {
		activePatches = p
		if restoreForGPUByCache[id] {
			replaced.Lock()
			replaced.uuid = id
			replaced.words = map[uint64]uint32{}
			replaced.Unlock()
		}
	}
}

// What the patches of a cache with a list of its own replaced, by address: the words that
// were in this copy of the firmware, kept on the device beside the cache so that ikernel can
// put them back for a system with a GPU. They are never in this repository: the file is made
// from the user's firmware when it is prepared. A cache patched by an fwprep that kept no
// such file has none (a patch already made tells nothing of what was there), and is not
// restored: its system draws on the CPU as before, until its firmware is installed again.
//
//	uuid 5d2c3c24243038ad87c8de1e45cab89c     the cache's, from its header
//	183aca964 xxxxxxxx                        address and word, hexadecimal, one a line
const restoreFile = "idroid-restore"

var replaced struct {
	sync.Mutex
	uuid  string // "" where the cache has no list of its own: nothing is kept
	words map[uint64]uint32
}

// saveReplaced adds what this run's patches replaced to dir's restoreFile. A word the file
// already has for the cache stays: it is the firmware's.
func saveReplaced(dir string) error {
	replaced.Lock()
	defer replaced.Unlock()
	if replaced.uuid == "" || len(replaced.words) == 0 {
		return nil
	}
	path := filepath.Join(dir, restoreFile)
	words := map[uint64]uint32{}
	for a, w := range replaced.words {
		words[a] = w
	}
	if b, err := os.ReadFile(path); err == nil {
		lines := strings.Split(string(b), "\n")
		if len(lines) > 0 && lines[0] == "uuid "+replaced.uuid {
			for _, l := range lines[1:] {
				var a uint64
				var w uint32
				if n, _ := fmt.Sscanf(l, "%x %x", &a, &w); n == 2 {
					words[a] = w
				}
			}
		}
	}
	addrs := make([]uint64, 0, len(words))
	for a := range words {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	var out strings.Builder
	fmt.Fprintf(&out, "uuid %s\n", replaced.uuid)
	for _, a := range addrs {
		fmt.Fprintf(&out, "%x %08x\n", a, words[a])
	}
	return writeFileAtomic(path, []byte(out.String()))
}

// A GPU that draws for the apps but not for the window server (ikernel's `--gpu-not
// backboardd`: a host that took the device under metal2vulkan's small floor, whose
// translator refuses the two-plane blends the watch's window server composites with) gets
// back only the words that are not the window server's: those of restoreFile but the first
// windowServerPatches patches' of the cache's list, in a file of the same form beside it.
const appsRestoreFile = "idroid-restore-apps"

const windowServerPatches = 2

// saveAppsRestore writes dir's appsRestoreFile from its restoreFile, where there is one for
// a cache with a list of its own.
func saveAppsRestore(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, restoreFile))
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if !strings.HasPrefix(lines[0], "uuid ") {
		return nil
	}
	id := strings.TrimPrefix(lines[0], "uuid ")
	patches, ok := patchesByCache[id]
	if !ok || !restoreForGPUByCache[id] || len(patches) < windowServerPatches {
		return nil
	}
	server := map[uint64]bool{}
	for _, p := range patches[:windowServerPatches] {
		for i := range p.words {
			server[p.addr+uint64(i)*4] = true
		}
	}
	out := lines[0] + "\n"
	for _, l := range lines[1:] {
		var a uint64
		var w uint32
		if n, _ := fmt.Sscanf(l, "%x %x", &a, &w); n == 2 && !server[a] {
			out += l + "\n"
		}
	}
	path := filepath.Join(dir, appsRestoreFile)
	if old, err := os.ReadFile(path); err == nil && string(old) == out {
		return nil
	}
	return writeFileAtomic(path, []byte(out))
}

// saveRestoreFiles writes both files for the cache in dir, after its patches were made: a
// fresh preparation and a later run of the patches alone leave the same two.
func saveRestoreFiles(dir string) error {
	if err := saveCPUOverlay(dir); err != nil {
		return err
	}
	if err := saveReplaced(dir); err != nil {
		return err
	}
	return saveAppsRestore(dir)
}

// The phone and pad have different UIKit addresses. Only include explicitly
// verified targets on the pad. The overlays modify private mappings only:
// snapshots depend on the window server, app rendering on whether the process
// itself has Metal. Those can differ on the same boot.
const phoneCacheUUID = "2031cc2ca338374fac86d04d7e4b2b5c"
const padCacheUUID = "a9b5c49dec3a39079f126fb734da05a1"
const cpuFile = "idroid-cpu"
const cpuAppsFile = "idroid-cpu-apps"

// For what a system needs with a GPU as well: the patches ikernel makes in each process's own
// copy of the cache on iOS, whatever draws the window server (kernel/loader.cpp).
const alwaysFile = "idroid-always"

// Also runs on an existing install from fwprep job. Only read the
// subcaches the overlay uses, and never rebase or modify them.
func saveCPUOverlay(dir string) error {
	main := filepath.Join(dir, "dyld_shared_cache_arm64e")
	f, err := os.Open(main)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var uuid [16]byte
	_, err = f.ReadAt(uuid[:], 0x58)
	f.Close()
	id := hex.EncodeToString(uuid[:])
	if err != nil || (id != phoneCacheUUID && id != padCacheUUID) {
		return nil
	}
	if id == phoneCacheUUID {
		return errors.Join(saveCPUFile(main, dir, id, cpuFile), saveCPUFile(main, dir, id, cpuAppsFile),
			saveCPUFile(main, dir, id, alwaysFile))
	}
	return errors.Join(saveCPUFile(main, dir, id, cpuFile), saveCPUFile(main, dir, id, alwaysFile))
}

// The file a patch with cpuSubcache goes to.
func overlayFile(p codePatch) string {
	switch {
	case p.always:
		return alwaysFile
	case p.cpuApp:
		return cpuAppsFile
	}
	return cpuFile
}

func saveCPUFile(main, dir, id, name string) error {
	path := filepath.Join(dir, name)
	var out strings.Builder
	fmt.Fprintf(&out, "uuid %s\n", id)
	for _, p := range codePatches {
		if p.cpuSubcache == "" || (id == padCacheUUID && !p.padCPU) || overlayFile(p) != name {
			continue
		}
		if err := checkCPUCode(main+p.cpuSubcache, p); err != nil {
			// An app boot can continue after a failed job. Discard a stale overlay.
			if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
				return e
			}
			return err
		}
		for i, w := range p.words {
			fmt.Fprintf(&out, "%x %08x\n", p.addr+4*uint64(i), w)
		}
	}
	out.WriteString("end\n")
	if old, err := os.ReadFile(path); err == nil && string(old) == out.String() {
		return nil
	}
	return writeFileAtomic(path, []byte(out.String()))
}

func checkCPUCode(path string, p codePatch) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(b)
	maps, err := plainMappings(b)
	if err != nil {
		return err
	}
	size := uint64(len(p.words) * 4)
	for _, m := range maps {
		if m.initp&4 != 0 && p.addr >= m.addr && size <= m.size && p.addr-m.addr <= m.size-size {
			off := m.foff + (p.addr - m.addr)
			sum := sha256.Sum256(b[off : off+size])
			if hex.EncodeToString(sum[:]) == p.sum {
				return nil
			}
		}
	}
	return fmt.Errorf("%s: unexpected CPU patch target at %#x", filepath.Base(path), p.addr)
}

var activePatches = codePatches

// applyCodePatches makes the code patches in b. The patches that are not made already
// are all checked before any is made: one that does not fit (a cache they were not made
// for) leaves the cache as it was, and the words of the ones before it as the firmware's
// for restoreFile - made half way, they would look made already on the next run, and
// their words could never be kept for ikernel to put back.
func applyCodePatches(b []byte) (int, error) {
	maps, err := plainMappings(b)
	if err != nil {
		return 0, err
	}
	type located struct {
		p   *codePatch
		off uint64
	}
	var todo []located
	done := 0
	for i := range activePatches {
		p := &activePatches[i]
		if p.cpuSubcache != "" {
			continue
		}
		for _, m := range maps {
			if p.addr < m.addr || p.addr >= m.addr+m.size {
				continue
			}
			off := m.foff + p.addr - m.addr
			if uint64(len(b))-off < uint64(max(len(p.words), len(p.expect)))*4 {
				return 0, fmt.Errorf("patch at %#x is out of range", p.addr)
			}
			same := true
			for i, w := range p.words {
				same = same && le.Uint32(b[off+uint64(i)*4:]) == w
			}
			if !same {
				for i, w := range p.expect {
					if have := le.Uint32(b[off+uint64(i)*4:]); have != w {
						return 0, fmt.Errorf("patch at %#x: found %#x, not %#x", p.addr, have, w)
					}
				}
				if have := sha256.Sum256(b[off : off+uint64(len(p.words))*4]); p.sum != "" && hex.EncodeToString(have[:]) != p.sum {
					return 0, fmt.Errorf("patch at %#x: not the code it was made for", p.addr)
				}
				todo = append(todo, located{p, off})
			}
			done++
			break
		}
	}
	replaced.Lock()
	for _, l := range todo {
		for i, w := range l.p.words {
			if replaced.uuid != "" {
				replaced.words[l.p.addr+uint64(i)*4] = le.Uint32(b[l.off+uint64(i)*4:])
			}
			le.PutUint32(b[l.off+uint64(i)*4:], w)
		}
	}
	replaced.Unlock()
	return done, nil
}

// Options are the host-dependent parts of the preparation.
type Options struct {
	Ldar    bool // LDAPR to LDAR: for a host without RCpc
	NoPauth bool // XPACI to NOP, the stubs' BRAA to BR: for a host without PAuth
	NoLse2  bool // objc_msgSend checks for an entry read in halves: for a host without LSE2
	// PACGA to a UDF that ikernel answers: for a host whose cores do not agree on it
	SoftPacga bool
}

// HostOptions are the options for the machine fwprep runs on (the phone, when the app
// installs the firmware). Elsewhere (a Mac preparing a cache for a device) they are the
// defaults, which suit a host with every feature.
func HostOptions() Options {
	o := hostOptions(runtime.GOOS, runtime.GOARCH, hostHWCap)
	o.SoftPacga = coresDiffer(pacgaByCore())
	return o
}

func hostOptions(goos, goarch string, hwcap func(uint64) bool) Options {
	linux := goos == "linux" || goos == "android"
	arm64 := goarch == "arm64"
	return Options{
		Ldar:    linux && arm64 && !hwcap(hwcapLRCPC),
		NoPauth: linux && arm64 && !hwcap(hwcapPACA),
		NoLse2:  linux && arm64 && !hwcap(hwcapUSCAT),
	}
}

const (
	atHWCap    = 16
	hwcapLRCPC = 1 << 15
	hwcapUSCAT = 1 << 25 // LSE2
	hwcapPACA  = 1 << 30
)

// hostHWCap reports whether AT_HWCAP has bit; true where the auxiliary vector cannot be read.
func hostHWCap(bit uint64) bool {
	aux, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return true
	}
	for i := 0; i+16 <= len(aux); i += 16 {
		if le.Uint64(aux[i:]) == atHWCap {
			return le.Uint64(aux[i+8:])&bit != 0
		}
	}
	return true
}

// An install can leave these out before unpacking. The standalone cache command
// also accepts a directory that already contains them.
func discardCacheFile(name string) bool {
	if !strings.HasPrefix(name, "dyld_shared_cache_arm64e") {
		return false
	}
	switch filepath.Ext(name) {
	case ".atlas", ".symbols", ".map":
		return true
	}
	return false
}

// prepareCache prepares the cache files in dir in place and deletes what the device has no
// use for (the symbols, the atlas).
func prepareCache(dir string, o Options, progress func(done, total int)) error {
	selectCodePatches(dir)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	sort.Strings(all)
	var files []string
	for _, p := range all {
		if discardCacheFile(filepath.Base(p)) {
			if err := os.Remove(p); err != nil {
				return err
			}
		} else {
			files = append(files, p)
		}
	}
	// The files are independent of each other: `workers` at once.
	var done atomic.Int64
	var failure error
	var mu sync.Mutex
	next := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range next {
				err := prepareCacheFile(p, o, true)
				mu.Lock()
				if err != nil && failure == nil {
					failure = fmt.Errorf("%s: %w", filepath.Base(p), err)
				}
				n := int(done.Add(1))
				if progress != nil {
					progress(n, len(files))
				}
				mu.Unlock()
			}
		}()
	}
	for _, p := range files {
		next <- p
	}
	close(next)
	wg.Wait()
	if failure != nil {
		return failure
	}
	return saveRestoreFiles(dir)
}

// The standalone cache command knows the UUID before any worker starts. During
// install a subcache may be unpacked before the main file, so leave the small
// UUID-dependent patch list for patchCache once all files are present.
func prepareCacheFile(path string, o Options, patch bool) error {
	return mapFile(path, func(b []byte) error {
		if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
			return nil
		}
		slide, err := slideMappings(b)
		if err != nil {
			return err
		}
		for _, m := range slide {
			if m.sfsize == 0 {
				continue
			}
			if _, err := applySlideV5(b, m); err != nil {
				return err
			}
		}
		plain, err := plainMappings(b)
		if err != nil {
			return err
		}
		for _, m := range plain {
			if m.initp&4 != 0 {
				rewriteTpidrro(b, m)
				rewriteCode(b, m, o)
			}
		}
		if patch {
			_, err = applyCodePatches(b)
		}
		return err
	})
}

// mapFile gives fn the file, mapped shared and writable: what fn changes is the file's.
// Sealed read-only cache files (e.g. macOS after sealMacSystemFiles) are made temporarily
// owner-writable and restored to their original mode once unmapped.
func mapFile(path string, fn func(b []byte) error) error {
	var restoreMode os.FileMode
	restore := false
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil && os.IsPermission(err) {
		if st, serr := os.Stat(path); serr == nil && st.Mode().Perm()&0o200 == 0 {
			if os.Chmod(path, st.Mode().Perm()|0o200) == nil {
				restoreMode = st.Mode().Perm()
				restore = true
				f, err = os.OpenFile(path, os.O_RDWR, 0)
			}
		}
	}
	if restore {
		defer os.Chmod(path, restoreMode)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 0x200 {
		return err
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	defer syscall.Munmap(b)
	return fn(b)
}

// patchCache makes the code patches alone, in a prepared cache: for a patch added since.
func patchCache(dir string) error {
	selectCodePatches(dir)
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		if err := mapFile(p, func(b []byte) error {
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return nil
			}
			_, err := applyCodePatches(b)
			return err
		}); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	return saveRestoreFiles(dir)
}

// A root prepared by an older fwprep gets the code patches added since, before a boot
// (`fwprep job`): the cache's files are patched in place, as `cache -patch-only` does, once for
// each version of the list (a patch already made is left). The Data volume is not touched.
const (
	watchCachePatchVersion = "2\n"       // 1: the empty face gallery; 2: appsRestoreFile
	phoneCachePatchVersion = "phone-9\n" // 1: display gamut; 2: display query retry budget (also iPad); 3: ChronoServices PNG icons; 4: snapshots' gamut; 5: also iPad; 6: SpringBoard snapshot; 7: App Library search; 8: Clock and Calendar bases; 9: skip cameracaptured ISP shader prewarm
)

func refreshCachePatches(root string) error {
	if isMac(root) {
		return nil // refreshMacCachePatches
	}
	version := phoneCachePatchVersion
	if isWatch(root) {
		version = watchCachePatchVersion
	}
	dir := ""
	for _, rel := range []string{"private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
		"System/Library/Caches/com.apple.dyld"} {
		d := filepath.Join(root, rel)
		if _, err := os.Stat(filepath.Join(d, "dyld_shared_cache_arm64e")); err == nil {
			dir = d
			break
		}
	}
	if dir == "" {
		return nil // no cache yet: an install prepares it with this list
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == version {
		return nil
	}
	if err := patchCache(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(version))
}

// The images that have PACGA (iOS 27.2.1's: 732 of them).
var pacgaImages = []string{
	"/usr/lib/libobjc.A.dylib",
	"/usr/lib/system/libsystem_trace.dylib",
	"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
	"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
	"/System/Library/Frameworks/Foundation.framework/Foundation",
	"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
}

// An iPhone's, iPad's or watch's cache whose PACGA were left, for want of the knowledge that this
// host's cores do not agree on it, has them rewritten before a boot (`fwprep job`): by an older
// fwprep, by one on a computer, or when Android let it run on some of the cores only. Preparing
// the firmware anew would mean downloading it again. Only the images above are looked at, which
// the main file's image table places. The stamp says it is done; where the cores agree, or cannot
// be asked, there is none, and the next boot asks them again.
const softPacgaVersion = "1\n"

func refreshSoftPacga(root string, cores func() []coreCode) error {
	if isMac(root) {
		return nil
	}
	dir := ""
	for _, rel := range []string{"private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
		"System/Library/Caches/com.apple.dyld"} {
		d := filepath.Join(root, rel)
		if _, err := os.Stat(filepath.Join(d, "dyld_shared_cache_arm64e")); err == nil {
			dir = d
			break
		}
	}
	if dir == "" {
		return nil // no cache yet: an install prepares it so
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/soft-pacga.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == softPacgaVersion {
		return nil
	}
	codes := cores()
	if !coresDiffer(codes) {
		return nil
	}
	fmt.Printf("this processor's cores do not agree on PACGA (%s): ikernel computes it for the shared cache\n",
		describeCores(codes))
	at, err := imageAddresses(filepath.Join(dir, "dyld_shared_cache_arm64e"), pacgaImages)
	if err != nil {
		return err
	}
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		if err := mapFile(p, func(b []byte) error {
			if !strings.HasPrefix(string(b[:7]), "dyld_v1") {
				return nil
			}
			plain, err := plainMappings(b)
			if err != nil {
				return err
			}
			for _, m := range plain {
				for _, a := range at {
					if m.initp&4 != 0 && a >= m.addr && a+32 <= m.addr+m.size {
						rewriteImage(b, m, m.foff+a-m.addr, Options{SoftPacga: true})
					}
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(softPacgaVersion))
}

// imageAddresses looks the named images up in the image table of a cache's main file
// (dyld_cache_header's imagesOffset and imagesCount, or the older fields where those are 0):
// 32 bytes each, the header's address first and the path's file offset at 24.
func imageAddresses(main string, names []string) ([]uint64, error) {
	var at []uint64
	err := mapFile(main, func(b []byte) error {
		size := uint64(len(b))
		off, count := uint64(le.Uint32(b[0x1C0:])), uint64(le.Uint32(b[0x1C4:]))
		if count == 0 {
			off, count = uint64(le.Uint32(b[0x18:])), uint64(le.Uint32(b[0x1C:]))
		}
		if off+count*32 > size {
			return fmt.Errorf("image table outside the file")
		}
		for i := uint64(0); i < count; i++ {
			e := b[off+i*32:]
			path := uint64(le.Uint32(e[24:]))
			if path >= size {
				continue
			}
			name, _, _ := bytes.Cut(b[path:min(path+1024, size)], []byte{0})
			if slices.Contains(names, string(name)) {
				at = append(at, le.Uint64(e))
			}
		}
		return nil
	})
	return at, err
}

const macCachePatchVersion = "mac-4\n" // mac-1: libmalloc fallback; mac-2: .resolve/33, umask perms, 8-bit FB, LaunchAgents prune; mac-3: HW cursor (CAUseSWCursor=false); mac-4: admin group darwin

func refreshMacCachePatches(root string) error {
	if !isMac(root) {
		return nil
	}
	var dir string
	for _, rel := range []string{
		"System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
		"System/Library/dyld",
	} {
		cand := filepath.Join(root, rel)
		if _, err := os.Stat(filepath.Join(cand, "dyld_shared_cache_arm64e")); err == nil {
			dir = cand
			break
		}
	}
	if dir == "" {
		return nil
	}
	stamp := filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version")
	if b, err := os.ReadFile(stamp); err == nil && string(b) == macCachePatchVersion {
		return nil
	}
	if err := patchCache(dir); err != nil {
		return err
	}
	if err := repairMacOSData(root); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(stamp), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(stamp, []byte(macCachePatchVersion))
}

// cloneCache puts the firmware's cache files from src into dir, as clones where the file
// system has them (APFS: only the blocks the preparation changes take space), for
// prepareCache to prepare: the main file and its subcaches, not the symbols, the atlas or
// what other tools leave beside them (ipsw's .a2s).
var cacheFileName = regexp.MustCompile(`^dyld_shared_cache_arm64e(\.[0-9]+(\.dyld[a-z]+)?)?$`)

func cloneCache(src, dir string) error {
	all, err := filepath.Glob(filepath.Join(src, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("no dyld_shared_cache_arm64e* in %s", src)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		to := filepath.Join(dir, filepath.Base(p))
		os.Remove(to)
		if runtime.GOOS == "darwin" && exec.Command("cp", "-c", p, to).Run() == nil {
			continue
		}
		if err := copyFile(p, to); err != nil {
			return err
		}
	}
	return nil
}

func cacheCmd(args []string) error {
	fl := flag.NewFlagSet("cache", flag.ExitOnError)
	from := fl.String("from", "", "the firmware's cache directory, copied into DIR first (DIR is otherwise prepared in place)")
	patchOnly := fl.Bool("patch-only", false, "only the code patches, in a prepared DIR")
	o := HostOptions()
	fl.BoolVar(&o.Ldar, "ldar", o.Ldar, "rewrite LDAPR to LDAR, for a device without RCpc (the default on such a device)")
	fl.BoolVar(&o.SoftPacga, "softpacga", o.SoftPacga, "have ikernel compute PACGA, for a device whose cores do not agree on it (the default on such a device)")
	fl.BoolVar(&o.NoPauth, "nopauth", o.NoPauth, "rewrite XPACI and the stubs' BRAA, for a device without PAuth (the default on such a device)")
	fl.BoolVar(&o.NoLse2, "nolse2", o.NoLse2, "make objc_msgSend check for a method cache's entry read in halves, for a device without LSE2 (the default on such a device)")
	fl.Parse(args)
	if fl.NArg() != 1 || (*from != "" && *patchOnly) {
		usage()
	}
	dir := fl.Arg(0)
	if *patchOnly {
		return patchCache(dir)
	}
	if *from != "" {
		if err := cloneCache(*from, dir); err != nil {
			return err
		}
	}
	return prepareCache(dir, o, func(done, total int) { fmt.Printf("progress %d %d\n", done, total) })
}
