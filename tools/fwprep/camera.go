// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blacktop/go-plist"
)

type cameraLens struct {
	Width, Height                       int
	PixelSize, FocalLength, LensFNumber *float64
	HasAutoFocus                        *bool
}

// The phone's capture profile (board D27). The guest provider reads this path on every device.
const cameraProfile = "System/Library/PrivateFrameworks/CMCapture.framework/D27/AVCaptureSession.plist"

// The iPad's (iPad14,1, board J310), which CMCapture itself reads there.
const padCameraProfile = "System/Library/PrivateFrameworks/CMCapture.framework/J310/AVCaptureSession.plist"

// The lens names the app's inventory uses, and what the guest provider makes of each: the stream
// byte its open of the kernel's device sends the app (iDroidStream) and the Fig port type its
// stream answers (iDroidPortType). "Back Ultra Wide Camera" is the back camera at its widest zoom
// ratio (the app's CameraLink.widestZoom); its D27 device is the profile's ultra wide one.
const ultraWideCamera = "Back Ultra Wide Camera"

// An iPad's only front camera (Center Stage), which becomes the "Front Camera".
const padFrontCamera = "Front Ultra Wide Camera"

var cameraLensKinds = map[string]struct {
	stream int
	port   string
}{
	"Back Camera":   {5, "PortTypeBack"},
	ultraWideCamera: {6, "PortTypeBackSuperWide"},
	"Front Camera":  {7, "PortTypeFront"},
}

// profileLensName is the inventory's name of the D27 profile device `unique`, or "" for none: the
// wide lenses by their own names, and the ultra wide one by any name that says so.
func profileLensName(unique string) string {
	switch unique {
	case "Back Camera", "Front Camera", ultraWideCamera:
		return unique
	}
	folded := strings.ToLower(strings.ReplaceAll(unique, " ", ""))
	if strings.HasPrefix(folded, "back") && (strings.Contains(folded, "ultrawide") || strings.Contains(folded, "superwide")) &&
		!strings.Contains(folded, "dual") && !strings.Contains(folded, "triple") {
		return ultraWideCamera
	}
	return ""
}

func cameraCmd(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("camera needs ROOT PROVIDER CAPABILITIES.json")
	}
	var lenses map[string]cameraLens
	inventory, err := os.ReadFile(args[2])
	if err != nil {
		return err
	}
	if err := json.Unmarshal(inventory, &lenses); err != nil {
		return err
	}
	for name, lens := range lenses {
		if _, known := cameraLensKinds[name]; !known || lens.Width <= 0 || lens.Height <= 0 ||
			lens.Width > 4096 || lens.Height > 4096 || lens.Width*lens.Height > 4096*3072 || (lens.Width|lens.Height)&1 != 0 {
			return fmt.Errorf("unsupported camera %q geometry %dx%d", name, lens.Width, lens.Height)
		}
	}
	root := args[0]
	// An iPad root has its own board's profile (and, after this, our D27 copy of it).
	path := filepath.Join(root, padCameraProfile)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		path = filepath.Join(root, cameraProfile)
	}
	original := path + ".idroid-original"
	source, err := os.ReadFile(original)
	if os.IsNotExist(err) {
		source, err = os.ReadFile(path)
		if err == nil {
			err = writeFileAtomic(original, source)
		}
	}
	if err != nil {
		return err
	}
	profile, err := configureCameraProfile(source, lenses)
	if err != nil {
		return err
	}
	module, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	if len(module) == 0 {
		return fmt.Errorf("empty camera provider")
	}
	target := filepath.Join(root, "System/Library/MediaCapture/ISP.mediacapture")
	if err = os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	if err = writeCameraFile(target, module); err != nil {
		return err
	}
	if err = writeCameraFile(path, profile); err != nil {
		return err
	}
	if provided := filepath.Join(root, cameraProfile); provided != path {
		if err = os.MkdirAll(filepath.Dir(provided), 0755); err != nil {
			return err
		}
		if err = writeCameraFile(provided, profile); err != nil {
			return err
		}
	}
	if err = defaultCameraEncoding(root); err != nil {
		return err
	}
	// The D27 guest selects robust panorama without a working robust processor.
	// Its high-resolution result then lacks CropRect and Camera crashes on stop.
	// Use the standard assembler for the bridged stream.
	if path == filepath.Join(root, cameraProfile) && lenses["Back Camera"].Width > 0 {
		if err = seedCameraPreference(root, "com.apple.act.plist", "robustPano.enable", false); err != nil {
			return err
		}
	}
	return publishCameraServices(filepath.Join(root, registryDir, registryFile))
}

func configureCameraProfile(source []byte, lenses map[string]cameraLens) ([]byte, error) {
	var profile map[string]any
	if _, err := plist.Unmarshal(source, &profile); err != nil {
		return nil, err
	}
	devices, _ := profile["AVCaptureDevices"].([]any)
	var active []any
	seen := map[string]bool{}
	// The back camera's preset names, which the ultra wide device takes where it has none.
	backPresets := map[string]any{}
	hasFront := false
	for _, entry := range devices {
		device, _ := entry.(map[string]any)
		switch unique, _ := device["uniqueName"].(string); unique {
		case "Back Camera":
			multi, _ := device["MultiStream"].(map[string]any)
			backPresets, _ = multi["AVCaptureSessionPresets"].(map[string]any)
		case "Front Camera":
			hasFront = true
		}
	}
	for _, entry := range devices {
		device, _ := entry.(map[string]any)
		unique, _ := device["uniqueName"].(string)
		name := profileLensName(unique)
		if unique == padFrontCamera && !hasFront {
			// Presented as the phone's front camera: under its own name, with the phone's port
			// type, iPadOS never opened it. Its distortion correction is the Apple ISP's.
			name = "Front Camera"
			device["uniqueName"] = name
			delete(device, "geometricDistortionCorrection")
			delete(device, "GeometricDistortionCorrectionExpandsImageDimensions")
		}
		lens, ok := lenses[name]
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		multi, _ := device["MultiStream"].(map[string]any)
		presets, _ := multi["AVCaptureSessionPresets"].(map[string]any)
		if len(presets) == 0 && name == ultraWideCamera {
			// D27's ultra wide device has no presets of its own (an S24 Ultra's firmware): it
			// takes the back camera's names, each set to this lens's own format below.
			presets = map[string]any{}
			for p := range backPresets {
				presets[p] = map[string]any{}
			}
		}
		if len(presets) == 0 {
			if name == ultraWideCamera { // optional: only this lens is left out
				fmt.Fprintf(os.Stderr, "camera: %s has no D27 session presets; left out\n", name)
				delete(seen, name)
				continue
			}
			return nil, fmt.Errorf("%s has no D27 session presets", name)
		}
		format := fmt.Sprintf("%dx%d", lens.Width, lens.Height)
		video := format
		formats := map[string]any{"Common": map[string]any{}, format: map[string]any{
			"Width": lens.Width, "Height": lens.Height, "CaptureStreamFormat": format, "MaxFrameRateOverride": 30}}
		if lens.Width >= 1280 && lens.Height >= 720 {
			video = "720p30"
			formats[video] = map[string]any{"Width": 1280, "Height": 720, "CaptureStreamFormat": format, "MaxFrameRateOverride": 30}
		}
		for p := range presets {
			if p == "Common" {
				continue
			}
			f := video
			if strings.Contains(p, "Photo") {
				f = format
			} else if strings.HasSuffix(p, "640x480") && lens.Width >= 640 && lens.Height >= 480 {
				// A VGA data output needs a 4:3 device format even when the
				// same physical stream also supplies 720p video (#2658).
				f = "640x480"
				formats[f] = map[string]any{"Width": 640, "Height": 480, "CaptureStreamFormat": format, "MaxFrameRateOverride": 30}
			}
			presets[p] = map[string]any{"DeviceFormat": f, "MinFrameRate": 15, "MaxFrameRate": 30}
		}
		device["stillImageNoiseReductionAndFusionScheme"] = 0
		device["MultiStream"] = map[string]any{"AVCaptureSessionPresets": presets, "AVCaptureDeviceFormats": formats,
			"FigCaptureStreamFormats": map[string]any{format: map[string]any{"SensorWidth": lens.Width, "SensorHeight": lens.Height, "MaxFrameRate": 30}}}
		if lens.HasAutoFocus != nil {
			device["hasAutoFocus"] = *lens.HasAutoFocus
			if !*lens.HasAutoFocus {
				device["smoothAutoFocusSupported"] = false
			}
		}
		props := map[string]any{}
		for key, value := range map[string]*float64{"PixelSize": lens.PixelSize, "FocalLength": lens.FocalLength, "LensFNumber": lens.LensFNumber} {
			if value != nil {
				props[key] = *value
			}
		}
		device["iDroidLensProperties"] = props
		kind := cameraLensKinds[name]
		device["iDroidStream"] = kind.stream
		device["iDroidPortType"] = kind.port
		active = append(active, device)
	}
	// The ultra wide lens is optional: a profile without its device keeps the other two.
	want := len(lenses)
	if _, wide := lenses[ultraWideCamera]; wide && !seen[ultraWideCamera] {
		fmt.Fprintf(os.Stderr, "camera: the D27 profile has no ultra wide device; %s left out\n", ultraWideCamera)
		want--
	}
	if len(active) == 0 || len(active) != want {
		return nil, fmt.Errorf("no matching D27 profile for the available lenses")
	}
	profile["AVCaptureDevices"] = active
	// Trim the firmware's large initial camera memory pools and turn off Apple-ISP/Neural
	// effects (Portrait blur/lighting, SemanticRendering, SoftISP, SmartCamera) that the
	// Camera2 NV12 passthrough never uses, so cameracaptured fits alongside iOS on 8 GB
	// phones without pinning hundreds of megabytes or prewarming unused compute shaders.
	if common, ok := profile["AVCaptureDeviceCommonSettings"].(map[string]any); ok {
		if _, ok := common["initialMemoryPoolSizeDistributionsMB"].(map[string]any); ok {
			common["initialMemoryPoolSizeDistributionsMB"] = map[string]any{
				"Default": 8, "RealTime": 24, "WriteCombine": 4,
			}
		}
		for _, k := range []string{
			"BackgroundBlurSupported", "BackgroundReplacementSupported",
			"ReactionEffectsSupported", "StudioLightingSupported",
			"smartCameraSupported", "softISPSupported",
			"livePhotoVitalityScoringSupported", "objectDetectionSupported",
			"faceTrackingSupported",
		} {
			if _, ok := common[k]; ok {
				common[k] = false
			}
		}
		for _, k := range []string{"SemanticRenderingVersion", "SWFRVersion", "DCProcessorVersion"} {
			if _, ok := common[k]; ok {
				common[k] = 0
			}
		}
	}
	return plist.Marshal(profile, plist.BinaryFormat)
}

func writeCameraFile(path string, data []byte) error {
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, data) {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return writeFileAtomic(path, data)
}

// The D27 software capture path can encode JPEG. Only seed the default when
// the guest user has not already selected a capture format.
func defaultCameraEncoding(root string) error {
	return seedCameraPreference(root, "com.apple.camera.plist", "CAMUserPreferenceCaptureEncodingBehavior", 1)
}

func seedCameraPreference(root, file, key string, value any) error {
	path := filepath.Join(root, "private/var/mobile/Library/Preferences", file)
	prefs := map[string]any{}
	raw, err := os.ReadFile(path)
	if err == nil {
		if _, err = plist.Unmarshal(raw, &prefs); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, ok := prefs[key]; ok {
		return nil
	}
	prefs[key] = value
	if key == "CAMUserPreferenceCaptureEncodingBehavior" {
		// CameraUI otherwise migrates Most Compatible back to High Efficiency
		// on first launch, requesting a file type the software encoder lacks.
		prefs["CAMUserPreferenceDidPerformSpatialOverCaptureHighEfficiencyUpgrade"] = true
	}
	out, err := plist.Marshal(prefs, plist.BinaryFormat)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return writeFileAtomic(path, out)
}

func publishCameraServices(path string) error {
	tree, err := readRegistry(path)
	if err != nil {
		return err
	}
	_, children, _ := registryNodes(tree)
	for _, child := range children {
		platform, services, _ := registryNodes(child)
		class, _ := platform.get("class")
		if class != vStr("AppleARMPE") {
			continue
		}
		ids := &ids{maxRegistryID(tree) + 1}
		for _, s := range cameraServices(ids) {
			idx := -1
			for i, entry := range services {
				node, _, _ := registryNodes(entry)
				cls, _ := node.get("class")
				if cls == vStr(s.class) {
					id, _ := node.get("id")
					v, ok := id.(vNum)
					if !ok {
						return fmt.Errorf("invalid %s service ID", s.class)
					}
					s.id = uint64(v)
					idx = i
					break
				}
			}
			if idx < 0 {
				services = append(services, nodeValue(s))
			} else {
				services[idx] = nodeValue(s)
			}
		}
		platform.set("children", services)
		return writeCameraFile(path, serializeRegistry(tree))
	}
	return fmt.Errorf("camera registry has no AppleARMPE")
}
