// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"github.com/blacktop/go-plist"
)

// Bump whenever the pruning rules change so existing roots automatically re-prune from
// launchd.plist.orig on the next `fwprep data`.
const launchdPruneVersion = "p1-2-v29\n"

// Daemons disabled in /private/var/db/com.apple.xpc.launchd/disabled.plist and removed
// from /System/Library/xpc/launchd.plist. Covers hardware drivers absent on Android,
// Apple Watch/Vision companion services, always-crashing daemons, background telemetry /
// proactive / Duet schedulers, and non-essential system services (Siri/AI,
// cellular/telephony, iCloud/Apple ID/Store/Wallet, Find My/Health, Screen Time/MDM,
// Continuity/AirDrop, widgets/Spotlight) that no foreground iOS app depends on.
//
// Daemons whose live clients retry-loop on bootstrap_look_up or break Home Screen boot
// (bluetoothd, wifid, WirelessRadioManager, PerfPowerServices, seld, aonsensed,
// biometrickitd.pearl, mobileactivationd, manageddeviced, sleepd) are intentionally NOT here.
var launchdDisabledLabels = []string{
	// Absent SEP DRM, IOWatchdog, NVMe panic dump, CoreDevice TCP pairing. fairplayd is
	// named for its SEP generation: H2 on the iPhone, A2 on the iPad. While launchd keeps
	// its MachServices, a synchronous request to com.apple.fairplayd.versioned waits for an
	// answer that never comes; locationd makes one on a queue its listener waits on, and
	// every client asking locationd (Settings' Date & Time, Shortcuts) hangs with it.
	// lskdd (FairPlay Live Streaming Key Delivery Daemon, gated on device-supports-gf2) hits
	// the same lack of SEP/FairPlay: it exits 92 in a 1s crash loop while launchd keeps
	// com.apple.lskdd.xpc registered, stalling mediaplaybackd on HLS setup until CoreMedia's
	// 100s XPC watchdog kills it.
	"com.apple.fairplayd.H2",
	"com.apple.fairplayd.A2",
	"com.apple.lskdd",
	"com.apple.watchdogd",
	"com.apple.DumpPanic",
	"com.apple.dt.remotepairingdeviced",

	// Apple Watch / Vision / companion sync (includes crash-looping replicatord).
	"com.apple.nanoprefsyncd.2",
	"com.apple.wcd",
	"com.apple.pairedsyncd",
	"com.apple.bulletindistributord",
	"com.apple.brook.brookcompaniond",
	"com.apple.nanophone",
	"com.apple.magicswitchd.companion",
	"com.apple.companioninferenceserviced",
	"com.apple.replicatord",
	"com.apple.nanotimekitcompaniond",
	"com.apple.watchpresenced",
	"com.apple.visioncompaniond",
	"com.apple.companionappd",

	// Hearing accessibility (Live Listen, hearing modes of AirPods and hearing devices): heard
	// talks to audioaccessoryd's com.apple.HearingModeService (cloudpaird, pruned below, which
	// without Bluetooth spins itself), reconnecting without pause while it is missing, and holds
	// launchd and itself busy and the interface stalled.
	"com.apple.accessibility.heard",

	// Hardware / firmware / accessory / UWB / NFC / camera ISP updaters absent on Android.
	"com.apple.iomfb_bics_daemon",
	"com.apple.iomfb_fdr_loader",
	"com.apple.mtmergeprops",
	"com.apple.batterytrapd",
	"com.apple.peakpowermanagerd",
	"com.apple.accessoryupdaterd",
	"com.apple.driverkitd",
	"com.apple.appleh13camerad",
	"com.apple.dietappleh13camerad",
	"com.apple.uarpassetmanagerd",
	"com.apple.uarpd",
	"com.apple.uarphidd",
	"com.apple.uarppersonalizationd",
	"com.apple.usbsmartcardreaderd",
	"com.apple.retimerd",
	"com.apple.ioupsd",
	"com.apple.wifiFirmwareLoader",
	"com.apple.corerepaird",
	"com.apple.sensorkitd",
	"com.apple.SensorKitALSHelper",
	"com.apple.facemetricsd",
	"com.apple.nearbyd",
	"com.apple.wirelessinsightsd",
	"com.apple.caraccessoryd",
	"com.apple.dockaccessoryd",
	"com.apple.nfcd",

	// OTA / crash reporters / daemons that immediately brk on unsupported host features.
	"com.apple.OTACrashCopier",
	"com.apple.OTATaskingAgent",
	"com.apple.mobile.softwareupdated",
	"com.apple.DumpBasebandCrash",
	"com.apple.terminusd",

	// Pure telemetry, analytics, and diagnostic uploaders.
	"com.apple.osanalytics.osanalyticshelper",
	"com.apple.osanalytics.osanalyticshelper.agent",
	"com.apple.analyticsagent",
	"com.apple.audioanalyticsd",
	"com.apple.ecosystemanalyticsd",
	"com.apple.geoanalyticsd",
	"com.apple.inputanalyticsd",
	"com.apple.wifianalyticsd",
	"com.apple.cloudtelemetryd",
	"com.apple.hangtelemetryd",
	"com.apple.libsqlite3.dbtelemetryd",
	"com.apple.usbctelemetryd",
	"com.apple.rtcreportingd",
	"com.apple.diagnosticspushd",
	"com.apple.logd_reporter",
	"com.apple.signpost.signpost_reporter",
	"com.apple.systemstats.microstackshot_periodic",
	"com.apple.nand.aspcarry",
	"com.apple.proactiveeventtrackerd",
	"com.apple.Maps.geocorrectiond",
	"com.apple.ap.adprivacyd",

	// Background Duet / proactive / AI / Fitness+ schedulers that trigger boot storms.
	"com.apple.contextstored",
	"com.apple.coreduetd",
	"com.apple.suggestd",
	"com.apple.siriknowledged",
	"com.apple.modelcatalogd",
	"com.apple.modelmanagerd",
	"com.apple.visualintelligenced",
	"com.apple.intelligenceflowd",
	"com.apple.intelligencecontextd",
	"com.apple.intelligenceplatformd",
	"com.apple.intelligencetasksd",
	"com.apple.callintelligenced",
	"com.apple.fitnessintelligenced",
	"com.apple.servicesintelligenced",
	"com.apple.spotlightknowledged",
	"com.apple.spotlightknowledged.updater",
	"com.apple.parsecd",
	"com.apple.triald",
	"com.apple.fitcore",
	"com.apple.fitcore.session",
	"com.apple.activityawardsd",
	"com.apple.activitysharingd",

	// Thread.
	"com.apple.ThreadCommissionerService",

	// Siri / Speech / AI / MicroLocation / AppIntents.
	"com.apple.sirittsd",
	"com.apple.corespeechd",
	"com.apple.ospredictiond",
	"com.apple.milod",

	// Cellular / Telephony / FaceTime / iMessage / Voicemail.
	"com.apple.CommCenter",
	"com.apple.CommCenterMobileHelper",
	"com.apple.telephonyutilities.callservicesd",
	"com.apple.callverificationd",
	"com.apple.voicemail.vmd",
	"com.apple.safetyalertsd",
	"com.apple.sosd",
	"com.apple.imagent",
	"com.apple.communicationtrustd",
	"com.apple.transparencyd",
	"com.apple.StatusKitAgent",
	"com.apple.sociallayerd",
	"com.apple.cmfsyncagent",

	// iCloud / Push / Apple ID / Store / TV / GameCenter / Wallet / Finance.
	"com.apple.backupd",
	"com.apple.ind",
	"com.apple.ndoagent",
	"com.apple.devicecheckd",
	"com.apple.amsengagementd",
	"com.apple.watchlistd",
	"com.apple.sportsd",
	"com.apple.itunescloudd",
	"com.apple.icloudmailagent",
	"com.apple.atc",
	"com.apple.biomesyncd",
	"com.apple.videosubscriptionsd",
	"com.apple.gamed",
	"com.apple.gamepolicyd",
	"com.apple.passd",
	"com.apple.seserviced",
	"com.apple.frauddefensed",

	// Routine / Maps Push / Health / BLE Beaconing / Crowdsourcing.
	"com.apple.routined",
	"com.apple.Maps.mapspushd",
	"com.apple.healthd",
	"com.apple.findmy.findmybeaconingd",
	"com.apple.pipelined",

	// Screen Time / Family Controls / MDM / Device Configuration.
	"com.apple.ScreenTimeSettingsAgent",
	"com.apple.UsageTrackingAgent",
	"com.apple.FamilyControlsAgent",
	"com.apple.ManagedSettingsAgent",
	"com.apple.familycircled",
	"com.apple.askpermissiond",
	"com.apple.deviceconfigurationd",
	"com.apple.DeviceConfigurationAgent",
	"com.apple.appmanagedfeaturesd",

	// Continuity / CarPlay / External Accessories / OTA Assets / Telemetry / Indexers.
	"com.apple.cloudpaird",
	"com.apple.coreservices.useractivityd",
	"com.apple.carkitd",
	"com.apple.deviceaccessd",
	"com.apple.bluetoothuserd",
	"com.apple.wifip2pd",
	"com.apple.MobileInternetSharing",
	"com.apple.analyticsd",
	"com.apple.privacyaccountingd",
	"com.apple.batteryintelligenced",
	"com.apple.powerexperienced",
	"com.apple.remoted",
	"com.apple.centaurid",
	"com.apple.networkserviceproxy",
	"com.apple.symptomsd",
	"com.apple.symptomsd-diag",
	"com.apple.symptomsd-darwin",
	"com.apple.symptomsd.distributed",
	"com.apple.symptomsd.helper",
	"com.apple.pfd",
	"com.apple.mediaanalysisd",

	// Widgets / Spotlight / Accessibility / Background indexers.
	"com.apple.AccessibilityUIServer",
	"com.apple.accessibility.axassetsd",
	"com.apple.corespotlightservice",
	// Aborts immediately with ENODEV (FileIndexerDaemon.swift:638) after probing unsupported
	// APFS/HFS volume fsctls and EndpointSecurity, crash-looping 20+ times during boot once
	// searchd / spotlight.IndexAgent are available on demand.
	"com.apple.fileindexerd",
	"com.apple.siriappintentsd",
	"com.apple.remoteappintentsd",
	"com.apple.contacts.postersyncd",
	"com.apple.contacts.donation-agent",
	"com.apple.assetsd.nebulad",
}

// iOS 和 iPadOS 按需启动账户相关服务，手表仍沿用原有的禁用策略。
var accountServiceLabels = []string{
	"com.apple.cloudd",
	"com.apple.apsd",
	"com.apple.appleaccountd",
	"com.apple.appleidsetupd",
	"com.apple.akd",
	"com.apple.cdpd",
	"com.apple.followupd",
	"com.apple.adid",
	"com.apple.ctkd",
	"com.apple.identityservicesd",
	"com.apple.syncdefaultsd",
	"com.apple.findmy.findmylocated",
	"com.apple.icloud.findmydeviced",
	"com.apple.icloud.searchpartyd",
}

// Daemons an earlier prune disabled that apps turned out to need: disableDaemons takes them
// out of disabled.plist again on roots that have them there.
//
//	com.apple.videocodecd: VideoToolbox's decompression sessions. Without it mediaplaybackd
//	crashes at its first video (FigXPCRemoteClientCreateSecondaryConnection on the missing
//	com.apple.coremedia.videocodecd.decompressionsession.xpc) and launchd restarts it every
//	10 s, so an app playing a video through AVPlayer waits on it: Sneaky Sasquatch's two intro
//	videos kept the screen black for about 25 s.
//	com.apple.nanoregistryd, com.apple.nanoregistrylaunchd: NanoRegistry. On the first boot of
//	a Data volume profiled sets TCC overrides while SpringBoard waits for its migration, and
//	tccd asks NanoRegistry for the paired devices: with the daemon gone tccd never answers,
//	and the boot stays on the Apple logo (issue #43).
//	com.apple.dasd: the Duet activity scheduler. PosterBoard makes its poster store (and with it
//	the Home Screen's wallpaper) in a task dasd runs: without it a new Data volume has no
//	wallpaper, ever.
//	com.apple.assistantd: Siri's daemon. Without it the Spotlight app is told again and again
//	that dictation's availability changed, and asks again each time: a processor kept busy
//	for as long as iOS runs.
//	com.apple.chronod: WidgetKit's timelines. Without it no widget has an entry to draw, and
//	the Home Screen's and Today View's widgets stay blank (the GPU is not the cause: SwiftUI's
//	RenderBox draws them on the CPU, RB_DISABLE_GPU=1). It keeps its eager RunAtLoad: see
//	launchdEagerLabels.
//	com.apple.locationd: CoreMotion's daemon. It serves apps' device motion (from the
//	device motion HID service) and tells backboardd's orientation manager which way up the
//	phone is held (from the device orientation one): without it the screen never turns with
//	the phone and the Level does not move.
//	com.apple.mobile.lockdown: lockdownd keeps the device's name (DeviceName in its
//	data_ark.plist); Settings' About > Name sets it over /var/run/lockdown.sock, the local
//	socket launchd makes for it, and without it a new name is not kept.
//	com.apple.sharingd: it also serves the share sheet's activity list (the Mach service
//	com.apple.sharing.sharesheet). Without it every app's share sheet presents empty: its
//	chrome is UIKit's, and the lookup of the service fails (issue #471).
//	com.apple.donotdisturbd: Focus. Settings' Focus pane reads the modes from its
//	com.apple.donotdisturb.service: without it the list is empty and no Focus can be set.
//	com.apple.liveactivitiesd: Live Activities (ActivityKit). The Clock's timers and alarms
//	are AlarmKit's, which alerts through a Live Activity: without it a timer that ends
//	shows nothing, and an app's activity never shows on the Lock Screen.
//	com.apple.photoanalysisd: the Photos widget asks it for featured photos and memories.
//	Without this on-demand service the widget stays on its gray placeholder.
//	com.apple.siriactionsd, com.apple.linkd: App Intents. A Control widget's extension makes
//	its control's action (LaunchAppIntent, LaunchCalculatorOpenIntent, StartTimerControlIntent,
//	BarcodeScannerIntent) a CHSIntentReference, and VoiceShortcutClient asks siriactionsd
//	(com.apple.siri.VoiceShortcuts.xpc) and linkd (com.apple.linkd.autoShortcut) for it.
//	With both disabled the connection is invalidated, the reference is nil and the extension
//	stops: "WidgetKit/ControlAction.swift:58: Fatal error: Can't create CHSIntentReference
//	from LaunchAppIntent: nilError", three rounds of every Control widget at each boot
//	(issues #703, #959). Both start only when asked for.
//	com.apple.intelligentroutingd: mediaremoted's route recommendations. While Control Center,
//	the Lock Screen or a media app shows, mediaremoted holds a session to it, and makes a new
//	one at once when that is invalidated: with the service gone that never ends (mediaremoted,
//	launchd and logd together kept about one processor busy for as long as they showed).
//	com.apple.generativeexperiencesd: Settings asks it for its providers and connects again
//	without a pause where the service is missing: now and then Settings and launchd kept 1.7
//	processors busy, also with Settings in the background.
//	com.apple.amsaccountsd, com.apple.appstored, com.apple.itunesstored,
//	com.apple.jetpackassetd: the App Store's. It looks up com.apple.xpc.amsaccountsd as it
//	opens, and with these disabled the lookup fails ("No such process") and the store shows
//	only that it cannot connect (issue #804). They start only when asked for.
//	com.apple.duetexpertd: Settings' and the Lock Screen's wallpaper gallery (Add New
//	Wallpaper) is the poster suggestions it serves: with the daemon gone the gallery waits on
//	its spinner for good (issue #847).
//	com.apple.mobileassetd: duetexpertd has it make the data vault of its
//	DuetExpertCenterAsset first (MAEnsureDataVault), and aborts when that fails: without
//	mobileassetd duetexpertd ends on a breakpoint each time it starts.
//	com.apple.bookassetd: Apple Books' asset and library daemon. Without its Mach service
//	(com.apple.bookassetd), importing and opening local EPUB/PDF files fails with XPC
//	connection invalidation and leaves the book stuck/unreadable. Starts on demand only.
//	com.apple.financed, com.apple.ScreenTimeAgent: the Wallet and Screen Time widgets
//	open their Core Data stores over XPC. Without these services they retry until
//	chronod's watchdog terminates the extensions.
//	com.apple.dmd: ScreenTimeAgent opens a DMFConnection (CATXPCTransport) to com.apple.dmd
//	and reconnects without a pause when that connection is invalidated: with dmd missing,
//	ScreenTimeAgent and launchd together kept one processor busy for as long as iOS ran.
//	com.apple.homed: Home needs the HomeKit service to finish loading its first screen.
//	com.apple.rapportd: homed connects to com.apple.CompanionLink, which rapportd serves;
//	with rapportd disabled, homed hammers that lookup in a retry storm and leaks Mach
//	receive ports until the global port table is exhausted. Starts strictly on demand
//	(pruneLaunchdCache strips LaunchEvents).
//	com.apple.biomed, com.apple.searchd, com.apple.spotlight.IndexAgent: assetsd looks up
//	biomed and com.apple.spotlight.IndexAgent. In this firmware com.apple.searchd actually
//	serves MachServices["com.apple.spotlight.IndexAgent"], while
//	com.apple.spotlight.IndexAgent only registers com.apple.spotlight.userfs; leaving
//	searchd disabled makes assetsd repeatedly recreate leo.sqlite and spin
//	SetStoreUpdateService, biomed, and dasd across multiple cores. Keep
//	com.apple.spotlight.IndexAgent here as well so older roots clear it from
//	disabled.plist. All start strictly on demand (pruneLaunchdCache strips LaunchEvents).
//	com.apple.accessoryd: CoreAccessories uses its transport server even for virtual
//	connections, such as an iAP2 GPS receiver. Keep the Mach services on demand without
//	starting any of the hardware transports at boot.
var launchdReenabledLabels = append([]string{
	"com.apple.accessoryd",
	"com.apple.biomed",
	"com.apple.searchd",
	"com.apple.spotlight.IndexAgent",
	"com.apple.homed",
	"com.apple.rapportd",
	"com.apple.videocodecd",
	"com.apple.nanoregistryd",
	"com.apple.nanoregistrylaunchd",
	"com.apple.dasd",
	"com.apple.assistantd",
	"com.apple.chronod",
	"com.apple.locationd",
	"com.apple.mobile.lockdown",
	"com.apple.sharingd",
	"com.apple.donotdisturbd",
	"com.apple.liveactivitiesd",
	"com.apple.photoanalysisd",
	"com.apple.siriactionsd",
	"com.apple.linkd",
	"com.apple.intelligentroutingd",
	"com.apple.generativeexperiencesd",
	"com.apple.amsaccountsd",
	"com.apple.appstored",
	"com.apple.itunesstored",
	"com.apple.jetpackassetd",
	"com.apple.duetexpertd",
	"com.apple.mobileassetd",
	"com.apple.bookassetd",
	"com.apple.financed",
	"com.apple.ScreenTimeAgent",
	"com.apple.dmd",
}, accountServiceLabels...)

// Poster (wallpaper) AppExtensions removed from launchd.plist's AppExtensions table. None:
// the wallpaper PosterBoard shows is whichever poster the Data volume has chosen, which can be
// one other than MercuryPosterExtension; with that poster's extension gone from the table the
// Home Screen has no wallpaper (and a folder's backdrop, drawn from it, is blank). Keeping them
// costs some boot time where PosterBoard starts them. The auto-removable proxy apps stay aside
// (data.go).
var launchdDisabledAppExtensions = []string{}

// Daemons that keep their eager RunAtLoad through the prune. A client that asks for a Mach
// service launchd only starts on demand gets an answer only if launchd can start it then;
// the ones here are asked for before anything else is running that could.
//
//	com.apple.chronod: CHSIntentReference, which every Control widget builds while SpringBoard
//	asks for its first entry (WidgetKit/ControlAction.swift:58). With chronod on demand, the
//	initializer returns nil with no error to carry - "Can't create CHSIntentReference from
//	StartTimerControlIntent: nilError" - and the widget traps at the same pc as the others:
//	CalculatorWidget, BarcodeScannerWidgetExtension, WorldClockWidget and
//	LauncherControlExtension, three rounds of four, and the Home Screen never gets an entry
//	(issue #342, a Xiaomi 15 and a Galaxy S23 Ultra with the same twelve traps).
var launchdEagerLabels = map[string]bool{
	"com.apple.chronod": true,
}

// Daemons that keep only their firmware RunAtLoad (KeepAlive and LaunchEvents still go): the
// owners of alerts scheduled before a reboot. A reminder or a timer set earlier fires from its
// daemon's own store, and with the daemon on demand nothing starts it until an app asks, so
// the alert came only once Reminders or Clock was opened (issue #740). On every root but a
// watch, which has no Reminders or Clock of these. Not eager, and not the whole notification
// stack: usernotificationsd and liveactivitiesd start when a client calls, as before.
//
//	com.apple.remindd: Reminders' due-date alerts.
//	com.apple.mobiletimerd: the Clock's alarms and timers.
var launchdStartupLabels = map[string]bool{
	"com.apple.remindd":      true,
	"com.apple.mobiletimerd": true,
}

// Core system daemons whose launchd.plist definitions stay completely untouched (eager
// RunAtLoad/KeepAlive/LaunchEvents preserved). Includes hardware-adjacent daemons whose
// clients spin-loop or stall backboardd if disabled or deferred.
var launchdCoreKeepLabels = map[string]bool{
	"com.apple.SpringBoard":                    true,
	"com.apple.backboardd":                     true,
	"com.apple.runningboardd":                  true,
	"com.apple.logd":                           true,
	"com.apple.UserEventAgent-System":          true,
	"com.apple.containermanagerd":              true,
	"com.apple.configd":                        true,
	"com.apple.distnoted.xpc.daemon":           true,
	"com.apple.fseventsd":                      true,
	"com.apple.mobile.keybagd":                 true,
	"com.apple.mobile.usermanagerd":            true,
	"com.apple.MobileFileIntegrity":            true,
	"com.apple.powerd":                         true,
	"com.apple.powerexceptionsd":               true,
	"com.apple.timed":                          true,
	"com.apple.syslogd":                        true,
	"com.apple.securityd":                      true,
	"com.apple.tccd":                           true,
	"com.apple.trustd":                         true,
	"com.apple.notifyd":                        true,
	"com.apple.cfprefsd.xpc.daemon.system":     true,
	"com.apple.lsd":                            true,
	"com.apple.mDNSResponder.reloaded":         true,
	"com.apple.audiomxd":                       true,
	"com.apple.iconservices.iconservicesagent": true,
	"com.apple.pluginkit.pkd":                  true,
	"com.apple.fonts.fontservicesd":            true,
	"com.apple.filesystems.apfs_iosd":          true,
	"com.apple.ClarityBoard":                   true,
	"com.apple.checkerboard":                   true,
	"com.apple.devicerecoveryassistant":        true,
	"com.apple.dhcp6d":                         true,
	"com.apple.sntpd":                          true,
	"com.apple.bluetoothd":                     true,
	"com.apple.wifid":                          true,
	"com.apple.WirelessRadioManager":           true,
	"com.apple.PerfPowerServices":              true,
	"com.apple.seld":                           true,
	"com.apple.aonsensed":                      true,
	"dev.idroid.installd":                      true,
}

const launchdCacheSumFile = ".launchd.sha256"

func launchdChecksum(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) + "\n"
}

func writeLaunchdCache(cachePath string, out []byte) error {
	if err := writeFileAtomic(cachePath, out); err != nil {
		return fmt.Errorf("write launchd.plist: %w", err)
	}
	_ = writeFileAtomic(filepath.Join(filepath.Dir(cachePath), launchdCacheSumFile), []byte(launchdChecksum(out)))
	return nil
}

// validBinaryPlist verifies that path holds a decodable bplist00 dictionary.
// For launchd.plist, a matching SHA-256 digest in .launchd.sha256 proves the
// file is byte-for-byte identical to the last valid cache written or verified
// by fwprep without decoding the full plist on every boot. Any missing or
// mismatched digest falls back to full plist decoding so partial interior
// corruption still triggers recovery from .orig.
func validBinaryPlist(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) < 8 || string(raw[:8]) != "bplist00" {
		return false
	}
	useSum := filepath.Base(path) == "launchd.plist"
	var sumPath, got string
	if useSum {
		sumPath = filepath.Join(filepath.Dir(path), launchdCacheSumFile)
		got = launchdChecksum(raw)
		if want, err := os.ReadFile(sumPath); err == nil && string(want) == got {
			return true
		}
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return false
	}
	if useSum {
		_ = writeFileAtomic(sumPath, []byte(got))
	}
	return true
}

// pruneLaunchdCache rewrites /System/Library/xpc/launchd.plist (the firmware's sole job
// cache) from a preserved .orig copy: core daemons stay untouched, disabled daemons are
// removed from LaunchDaemons (so launchd never registers their MachServices or spawns them
// on demand), and other daemons lose eager RunAtLoad/KeepAlive and normally LaunchEvents
// while keeping their MachServices intact so they still launch on demand.
func pruneLaunchdCache(root string) error {
	xpcDir := filepath.Join(root, "System/Library/xpc")
	cachePath := filepath.Join(xpcDir, "launchd.plist")
	origPath := cachePath + ".orig"
	stampPath := filepath.Join(xpcDir, ".launchd.pruned")

	_, cacheErr := os.Stat(cachePath)
	_, origErr := os.Stat(origPath)
	if os.IsNotExist(cacheErr) && os.IsNotExist(origErr) {
		return nil
	}
	var raw []byte
	var doc map[string]any
	if origErr == nil {
		if b, err := os.ReadFile(stampPath); err == nil && string(b) == launchdPruneVersion && validBinaryPlist(cachePath) {
			return nil
		}
		var err error
		raw, err = os.ReadFile(origPath)
		if err != nil {
			return fmt.Errorf("read launchd.plist.orig: %w", err)
		}
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("unmarshal launchd.plist: %w", err)
		}
	} else if os.IsNotExist(origErr) {
		if cacheErr != nil {
			return cacheErr
		}
		var err error
		raw, err = os.ReadFile(cachePath)
		if err != nil {
			return fmt.Errorf("read launchd.plist: %w", err)
		}
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("unmarshal launchd.plist: %w", err)
		}
		// Do not make an incomplete input the permanent source for later retries.
		if _, ok := doc["LaunchDaemons"].(map[string]any); !ok {
			return fmt.Errorf("launchd.plist has no LaunchDaemons dictionary")
		}
		if err := writeFileAtomic(origPath, raw); err != nil {
			return fmt.Errorf("backup launchd.plist: %w", err)
		}
	} else {
		return origErr
	}

	watch := isWatch(root)
	pruneLaunchdDocFor(doc, watch)
	// iDroid's own jobs go into the same write: a cache made again from .orig never stands
	// without them, whatever happens after this. (They are built for the phone's system.)
	if lds, ok := doc["LaunchDaemons"].(map[string]any); ok && !watch {
		ownJobs(root, lds)
	}

	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return fmt.Errorf("marshal launchd.plist: %w", err)
	}
	if err := writeLaunchdCache(cachePath, out); err != nil {
		return err
	}
	if !watch {
		if st, err := os.Stat(cachePath); err == nil {
			_ = writeFileAtomic(filepath.Join(xpcDir, ".launchd.own"), []byte(ownJobsStamp(root, st)))
		}
	}
	return writeFileAtomic(stampPath, []byte(launchdPruneVersion))
}

// On a watch the system application is Carousel, and the daemons that keep a phone in
// touch with its watch are the watch's own: they stay.
var watchKeepLabels = map[string]bool{
	"com.apple.Carousel": true,
}
var watchOwnLabels = map[string]bool{
	"com.apple.nanoprefsyncd.2":            true,
	"com.apple.wcd":                        true,
	"com.apple.pairedsyncd":                true,
	"com.apple.bulletindistributord":       true,
	"com.apple.nanophone":                  true,
	"com.apple.companioninferenceserviced": true,
	"com.apple.nanotimekitcompaniond":      true,
	"com.apple.watchpresenced":             true,
}

// Disabled on a watch only: healthlited asserts the Mach timebase is the Apple chips' 125/3,
// and here the guest reads the host's counter, whose rate is the host's. locationd: a watch's
// registry has no motion sensors to serve (registry.go), and it was never run there.
var watchDisabledLabels = []string{
	"com.apple.accessoryd",
	"com.apple.biomed",
	"com.apple.searchd",
	"com.apple.spotlight.IndexAgent",
	"com.apple.homed",
	"com.apple.rapportd",
	"com.apple.healthlited",
	"com.apple.locationd",
}

// productName returns SystemVersion.plist's ProductName for root, or "" if unavailable.
func productName(root string) string {
	b, err := os.ReadFile(filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist"))
	if err != nil {
		return ""
	}
	var sv struct{ ProductName string }
	if _, err := plist.Unmarshal(b, &sv); err != nil {
		return ""
	}
	return sv.ProductName
}

// isWatch says whether the root's firmware is watchOS (SystemVersion.plist's ProductName).
func isWatch(root string) bool { return productName(root) == "Watch OS" }

// isMac says whether the root's firmware is macOS (SystemVersion.plist's ProductName).
func isMac(root string) bool { return productName(root) == "macOS" }

// disabledLabels are the labels disabled on the root's kind of device.
func disabledLabels(watch bool) []string {
	if !watch {
		return launchdDisabledLabels
	}
	var out []string
	for _, l := range launchdDisabledLabels {
		if !watchOwnLabels[l] {
			out = append(out, l)
		}
	}
	out = append(out, watchDisabledLabels...)
	return append(out, accountServiceLabels...)
}

func pruneLaunchdDoc(doc map[string]any) { pruneLaunchdDocFor(doc, false) }

func pruneLaunchdDocFor(doc map[string]any, watch bool) {
	if lds, ok := doc["LaunchDaemons"].(map[string]any); ok {
		disabled := map[string]bool{}
		for _, l := range disabledLabels(watch) {
			disabled[l] = true
		}
		for key, rawJob := range lds {
			job, ok := rawJob.(map[string]any)
			if !ok {
				continue
			}
			label, _ := job["Label"].(string)
			if launchdCoreKeepLabels[label] || launchdEagerLabels[label] || (watch && watchKeepLabels[label]) {
				continue
			}
			if disabled[label] {
				delete(lds, key)
				continue
			}
			// Keep MachServices (and all other attributes) so user-facing daemons start on demand.
			if watch || !launchdStartupLabels[label] {
				delete(job, "RunAtLoad")
			}
			delete(job, "KeepAlive")
			// On iOS, weatherd relies on the firmware's XPC activity and background
			// URL session events to wake before Weather opens.
			if watch || label != "com.apple.weatherd" {
				delete(job, "LaunchEvents")
			}
		}
	}
	if appex, ok := doc["AppExtensions"].(map[string]any); ok {
		for _, key := range launchdDisabledAppExtensions {
			delete(appex, key)
		}
	}
}

// GuestFiles installs the bundled daemons in /usr/libexec before launchd starts.
const installerJobKey = "/System/Library/LaunchDaemons/dev.idroid.installd.plist"
const dnsJobKey = "/System/Library/LaunchDaemons/dev.idroid.dns.plist"
const locationJobKey = "/System/Library/LaunchDaemons/dev.idroid.location.plist"
const mdnsJobKey = "/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist"

func installerJob() map[string]any {
	return map[string]any{
		"Label":            "dev.idroid.installd",
		"ProgramArguments": []any{"/usr/libexec/idroid-installd"},
		"UserName":         "root",
		"RunAtLoad":        true,
		"KeepAlive":        true,
		"ProcessType":      "Background",
	}
}

func locationJob() map[string]any {
	return map[string]any{
		"Label":            "dev.idroid.location",
		"ProgramArguments": []any{"/usr/libexec/idroid-location"},
		"UserName":         "root",
		"RunAtLoad":        true,
		"KeepAlive":        map[string]any{"SuccessfulExit": false},
		"ProcessType":      "Background",
	}
}

// Bump whenever installerJob, locationJob, or the DNS job definition changes.
const ownJobsStampVersion = "own-v1"

func ownJobsStamp(root string, st os.FileInfo) string {
	_, dnsErr := os.Stat(filepath.Join(root, "usr/libexec/idroid-dns"))
	_, locErr := os.Stat(filepath.Join(root, "usr/libexec/idroid-location"))
	var ino uint64
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		ino = sys.Ino
	}
	return fmt.Sprintf("%s dns=%t loc=%t size=%d mtime=%d ino=%d\n",
		ownJobsStampVersion, dnsErr == nil, locErr == nil, st.Size(), st.ModTime().UnixNano(), ino)
}

// ensureOwnJobs puts iDroid's daemons into /System/Library/xpc/launchd.plist where they are
// missing or differ (`fwprep data`, and `fwprep job`, which the app runs before each boot).
// pruneLaunchdCache puts them in too when it makes the cache again from the firmware's.
func ensureOwnJobs(root string) error {
	if isWatch(root) {
		return nil // iDroid's daemons are built for the phone's system
	}
	xpcDir := filepath.Join(root, "System/Library/xpc")
	cachePath := filepath.Join(xpcDir, "launchd.plist")
	st, err := os.Stat(cachePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read launchd.plist: %w", err)
	}
	ownStampPath := filepath.Join(xpcDir, ".launchd.own")
	wantStamp := ownJobsStamp(root, st)
	if b, err := os.ReadFile(ownStampPath); err == nil && string(b) == wantStamp && validBinaryPlist(cachePath) {
		return nil
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return fmt.Errorf("read launchd.plist: %w", err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("unmarshal launchd.plist: %w", err)
	}
	lds, ok := doc["LaunchDaemons"].(map[string]any)
	if !ok {
		return fmt.Errorf("launchd.plist has no LaunchDaemons")
	}
	if ownJobs(root, lds) {
		out, err := plist.Marshal(doc, plist.BinaryFormat)
		if err != nil {
			return fmt.Errorf("marshal launchd.plist: %w", err)
		}
		if err := writeLaunchdCache(cachePath, out); err != nil {
			return err
		}
		if st, err = os.Stat(cachePath); err == nil {
			wantStamp = ownJobsStamp(root, st)
		}
	}
	_ = writeFileAtomic(ownStampPath, []byte(wantStamp))
	return nil
}

// ownJobs puts iDroid's jobs into a cache's LaunchDaemons: the installer always, the DNS
// stand-in where its binary is (and mDNSResponder then gives up its service). Says whether
// anything changed.
func ownJobs(root string, lds map[string]any) bool {
	want := installerJob()
	changed := !reflect.DeepEqual(lds[installerJobKey], want)
	lds[installerJobKey] = want
	mdns, _ := lds[mdnsJobKey].(map[string]any)
	services, _ := mdns["MachServices"].(map[string]any)
	const service = "com.apple.dnssd.service"
	_, err := os.Stat(filepath.Join(root, "usr/libexec/idroid-dns"))
	if err == nil && services != nil {
		// Started with the system, not by its first DNS-SD request: libc's lookups reach
		// mDNSResponder through its own socket, and resolve only once idroid-dns has published
		// en0's service with its server (guest/dns/idroid-dns.c).
		job := map[string]any{
			"Label":            "dev.idroid.dns",
			"ProgramArguments": []any{"/usr/libexec/idroid-dns"},
			"UserName":         "mobile",
			"MachServices":     map[string]any{service: true},
			"RunAtLoad":        true,
			"KeepAlive":        true,
		}
		changed = changed || services[service] != nil || !reflect.DeepEqual(lds[dnsJobKey], job)
		delete(services, service)
		lds[dnsJobKey] = job
	} else if os.IsNotExist(err) && lds[dnsJobKey] != nil && services != nil {
		delete(lds, dnsJobKey)
		services[service] = true
		changed = true
	}
	// The location daemon (guest/location), where the app has put it there: it runs from the
	// start and is started again unless it ended by itself (an iOS without the interface it
	// uses).
	_, err = os.Stat(filepath.Join(root, "usr/libexec/idroid-location"))
	if err == nil {
		job := locationJob()
		changed = changed || !reflect.DeepEqual(lds[locationJobKey], job)
		lds[locationJobKey] = job
	} else if os.IsNotExist(err) && lds[locationJobKey] != nil {
		delete(lds, locationJobKey)
		changed = true
	}
	return changed
}

func jobCmd(args []string) error {
	fl := flag.NewFlagSet("job", flag.ExitOnError)
	root := fl.String("root", "", "the root")
	packages := fl.Bool("packages", false, "register the launch daemons of the rootless bootstrap's packages")
	fl.Parse(args)
	if *root == "" || fl.NArg() != 0 {
		usage()
	}
	// macOS has its own offline launchd pruning (pruneMacLaunchd) and no iOS guest daemons,
	// so `fwprep job` refreshes macOS launchd pruning, shared-cache patches, the DNS bridge
	// job (after cache repairs, which may re-prune launchd from .orig), and the login
	// background and password hint for older roots.
	if isMac(*root) {
		if err := refreshMacLaunchd(*root); err != nil {
			return err
		}
		if err := refreshMacCachePatches(*root); err != nil {
			return err
		}
		if err := ensureMacDNSJob(*root); err != nil {
			return err
		}
		if err := ensureMacDisplayOverride(*root); err != nil {
			return err
		}
		// Like Wi-Fi on iOS: a damaged preferences file must not stop the boot.
		if err := syncMacEthernet(*root); err != nil {
			fmt.Fprintf(os.Stderr, "fwprep: cannot set macOS's Ethernet address: %v\n", err)
		}
		if err := preferMacLoginJPEG(*root); err != nil {
			return err
		}
		if err := refreshMacLoginHint(*root); err != nil {
			return err
		}
		if err := refreshMacSetuidModes(*root); err != nil {
			return err
		}
		return refreshMacDefaultWallpaper(*root)
	}
	// A root prepared by an older fwprep gets this one's daemon lists without a firmware
	// install. The disabled overrides first, then the cache, which is made again from .orig
	// with iDroid's jobs in it and stamped only once written (pruneLaunchdCache does nothing
	// where the stamp is this version): a step that fails leaves the next run to finish it.
	// A broken staged bundle must not strand the independent launchd migration.
	// Packages' daemons go first where this boot is to have none (the setting off, a safe
	// boot), whatever fails after this: a boot meant to be without them must not start the
	// ones an earlier boot registered.
	var packagesErr error
	if !*packages {
		if packagesErr = syncPackageJobs(*root, false); packagesErr != nil {
			packagesErr = fmt.Errorf("the packages' launch daemons are still registered: %w", packagesErr)
		}
	}
	// Before what may fail and end this, too: the list of the daemons tweaks ask for is made
	// of the tweaks there are now, and a boot must not go by the one of an earlier boot.
	if err := syncTweakDaemons(*root, *packages && !isWatch(*root)); err != nil {
		fmt.Fprintf(os.Stderr, "fwprep: cannot list the daemons tweaks ask for: %v\n", err)
	}
	// The packages' IOKit services too, before what may fail: a boot without packages has
	// none, nor any of the firmware's jobs such a service brought back.
	restored, err := syncPackageServices(*root, *packages && !isWatch(*root))
	if err != nil {
		fmt.Fprintf(os.Stderr, "fwprep: cannot list the packages' IOKit services: %v\n", err)
		if !*packages {
			packagesErr = errors.Join(packagesErr, fmt.Errorf("the packages' IOKit services are still listed: %w", err))
		}
	}
	if len(restored) == 0 {
		if err := syncRestoredJobs(*root, nil); err != nil {
			packagesErr = errors.Join(packagesErr, fmt.Errorf("jobs a package brought back are still registered: %w", err))
		}
	}
	stageErr := stageSystemApps(*root)
	jobErr := disableDaemonsBut(filepath.Join(*root, "private/var/db/com.apple.xpc.launchd"), isWatch(*root), restored)
	if jobErr == nil {
		jobErr = pruneLaunchdCache(*root)
	}
	if stageErr != nil || jobErr != nil || packagesErr != nil {
		return errors.Join(packagesErr, stageErr, jobErr)
	}
	if err := refreshCachePatches(*root); err != nil {
		return err
	}
	if err := refreshSoftPacga(*root, pacgaByCore); err != nil {
		return err
	}
	if !isWatch(*root) {
		// Wi-Fi registration can retry next boot. A damaged preferences
		// file must not prevent DNS registration or the CPU overlay refresh.
		if err := syncWifiService(*root, true); err != nil {
			fmt.Fprintf(os.Stderr, "fwprep: cannot refresh Wi-Fi service: %v\n", err)
		}
	}
	if err := ensureOwnJobs(*root); err != nil {
		return err
	}
	// Once the cache is whole and made of the firmware's again, where it had to be: the jobs
	// packages' services bring back.
	if len(restored) > 0 {
		if err := syncRestoredJobs(*root, restored); err != nil {
			fmt.Fprintf(os.Stderr, "fwprep: cannot bring back the jobs of the packages' IOKit services: %v\n", err)
		}
	}
	// After the cache is whole: a package's job must not keep the system's from being made.
	// (Taking them out was done first, and again here costs a look at the cache.)
	if err := syncPackageJobs(*root, *packages && !isWatch(*root)); err != nil {
		if !*packages {
			return fmt.Errorf("the packages' launch daemons are still registered: %w", err)
		}
		fmt.Fprintf(os.Stderr, "fwprep: cannot register the packages' launch daemons: %v\n", err)
	}
	if err := saveCPUOverlay(filepath.Join(*root, "private/preboot/Cryptexes/OS", iosCacheDir)); err != nil {
		return err
	}
	// The app runs this before every boot.
	clearSetAside(*root)
	// Last: a failure here must not hold the other jobs back.
	return quarantineBrokenPosters(*root)
}
