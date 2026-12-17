// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;
import android.view.Display;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Hardware rendering (gpu/README.md): the GPU's host, a process of this app beside iOS's.
 * The package carries it as three native libraries, the one place an app may execute a
 * file from: libgpuhost.so (gpu-host), libreims_vgpu.so (the library it holds the device
 * of) and libreims_vgpu_compile.so (the library's shader compile helper). iOS's side, the
 * Metal bundle, is among the package's assets and goes into the root at every boot, so
 * the two ends are always of one build.
 */
final class Gpu {
    private static final String TAG = "iDroid";
    /** The host's socket, in the abstract namespace: this app's processes alone may connect. */
    private static final String SOCKET = "@dev.idroid.panel.gpu";
    /** The Metal bundle: the phone's, the watch's, and macOS's (Contents/MacOS layout). */
    private static final String BUNDLE = "assets/gpu/reims-graphics.bundle/";
    private static final String WATCH_BUNDLE = "assets/gpu-watch/reims-graphics.bundle/";
    private static final String MAC_BUNDLE = "assets/gpu-mac/reims-graphics.bundle/";
    /** The GPU's host, as the package carries it. */
    static final String HOST = "libgpuhost.so";
    static final String[] PROGRAMS = {HOST, "libreims_vgpu_compile.so", "libidroidrelay.so"};

    private Gpu() { }

    // The host and its Vulkan library need pthread_cond_clockwait and memfd_create.
    static boolean supportsHost() {
        return Build.VERSION.SDK_INT >= 30;
    }

    /**
     * Mesa's Turnip (Adreno) and PanVK (ARM Mali Bifrost/Valhall over mali_kbase) and what loads
     * them (libidroid_vulkan.so + libadrenotools via gpu-host --driver), where the device's own
     * driver is below metal2vulkan's floor.
     */
    static final String TURNIP = "libvulkan_freedreno.so";
    static final String PANVK = "libvulkan_panfrost.so";
    private static final String SHIM = "libidroid_vulkan.so";
    /** Beside the root: the driver the last host that took a device had ("system", "turnip", "panvk"). */
    static final String DRIVER = "gpu-driver";

    enum Driver {
        SYSTEM("system", "the device's driver"),
        TURNIP("turnip", "Turnip"),
        PANVK("panvk", "PanVK");
        final String id, label;
        Driver(String id, String label) { this.id = id; this.label = label; }
    }

    enum DriverMode {
        AUTO(R.string.settings_gpu_driver_auto),
        TURNIP(R.string.settings_gpu_driver_turnip),
        SYSTEM(R.string.settings_gpu_driver_system);

        private static final String PREF = "gpu_driver_mode";
        final int label;

        DriverMode(int label) {
            this.label = label;
        }

        static DriverMode current(Context c) {
            String saved = c.getSharedPreferences("panel", Context.MODE_PRIVATE).getString(PREF, AUTO.name());
            try { return valueOf(saved); }
            catch (IllegalArgumentException e) { return AUTO; }
        }

        void save(Context c) {
            c.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putString(PREF, name()).apply();
        }
    }

    private static boolean prefersTurnipSoc() {
        if (android.os.Build.VERSION.SDK_INT < 31) return false;
        String soc = android.os.Build.SOC_MODEL;
        return "SM6475".equalsIgnoreCase(soc);
    }

    enum TurnipMode {
        SAFE(R.string.settings_turnip_safe, "TU_DEBUG=noubwc"),
        UBWC_HINT(R.string.settings_turnip_ubwc_hint, "TU_DEBUG=", "FD_DEV_FEATURES=enable_tp_ubwc_flag_hint=1"),
        UBWC(R.string.settings_turnip_ubwc, "TU_DEBUG="),
        SYSMEM(R.string.settings_turnip_sysmem, "TU_DEBUG=sysmem,noubwc");

        private static final String PREF = "turnip_mode";
        final int label;
        private final String[] env;

        TurnipMode(int label, String... env) {
            this.label = label;
            this.env = env;
        }

        static TurnipMode current(Context c) {
            String saved = c.getSharedPreferences("panel", Context.MODE_PRIVATE).getString(PREF, SAFE.name());
            try { return valueOf(saved); }
            catch (IllegalArgumentException e) { return SAFE; }
        }

        void save(Context c) {
            c.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putString(PREF, name()).apply();
        }
    }

    /** The user's choice to have iOS drawn on the CPU where the GPU cannot draw for it. */
    private static final String CPU_PREF = "cpu_rendering";

    static boolean cpuChosen(Context c) {
        return c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(CPU_PREF, false);
    }

    static void chooseCpu(Context c, boolean on) {
        c.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putBoolean(CPU_PREF, on).apply();
    }

    /**
     * Drawn on the CPU iOS is slow, and where that was what a device got without asking, it
     * read as a bug of iDroid's. So a device whose GPU cannot draw for iOS is not supported:
     * the guide stops at its GPU step and a boot does not start (Kernel.boot), unless the
     * user chose CPU rendering there, told what to expect (SetupActivity.chooseCpu; Settings
     * turns it off again). For development an empty file no-gpu beside the root leaves the
     * GPU out on purpose.
     */
    static boolean cpuAllowed(Context c, File home) {
        return cpuChosen(c) || new File(home, "no-gpu").exists();
    }

    /**
     * Starts the host and returns ikernel's options for a boot that draws with it; none
     * where there is no host to start. See attempts() for driver and compositor selection.
     */
    static List<String> start(Context c, File home, PhoneDisplay display, boolean enableCamera) {
        return start(c, home, display, enableCamera, null);
    }

    /**
     * Same as {@link #start(Context, File, PhoneDisplay, boolean)}, running {@code beforeOptions}
     * (if non-null) before selecting the panel mode when it comes from the guest identity file
     * (iPad), and otherwise after gpu-host is listening and before inspecting root state
     * (wallpaper cache and camera provider) so guest preparation can overlap Vulkan startup.
     */
    static List<String> start(Context c, File home, PhoneDisplay display, boolean enableCamera,
            Runnable beforeOptions) {
        if (!supportsHost()) return Collections.emptyList();
        String libs = c.getApplicationInfo().nativeLibraryDir;
        File host = new File(libs, HOST);
        if (!host.exists() || new File(home, "no-gpu").exists()) return Collections.emptyList();
        File dir = new File(home, "gpu"), log = new File(home, "gpu-host.log");
        new File(dir, "tmp").mkdirs();
        try {
            Device device = Device.current(c);
            File bundleDst = new File(home, "root/System/Library/Extensions/reims-graphics.bundle");
            String bundleAsset = device == Device.WATCH ? WATCH_BUNDLE : device == Device.MAC ? MAC_BUNDLE : BUNDLE;
            if (!installBundle(c, bundleAsset, bundleDst)) {
                boolean hasMacBundle = device == Device.MAC
                        && new File(bundleDst, "Contents/MacOS/reims-graphics").exists();
                if (!hasMacBundle) return Collections.emptyList();
            }
            invalidateStaleCache(c, dir, host, bundleDst);
            // Inspect the previous boot's log before clearing it (preferTurnip).
            List<Attempt> order = attempts(c, home, device);
            log.delete();
            boolean prepDone = false;
            if (beforeOptions != null && needsIdentityPanel(device, display)) {
                beforeOptions.run();
                prepDone = true;
            }
            boolean timedOut = false;
            for (Attempt a : order) {
                // The frames go to this app's window through the relay the package carries for a
                // host of another user (the development boot's): for this one it only connects.
                // For debugging, a file gpu-host.args beside the root, one argument a line: the
                // host's options (-v, --trace: a line for each command buffer), after
                // the driver's, so that they can change them. Production boots omit -v.
                List<String> cmd = a.command(c, host);
                cmd.addAll(hostFlags(home));
                // The pictures are the guest's panel (--mode): the app lays the panel out by
                // them, and the identity says what the guest was told to draw. A watch's stay the
                // iPhone's, as its case is sized from the watch's own (PanelView, WatchCase).
                if (device == Device.MAC) {
                    int[] geom = Device.macPanelGeometry(c);
                    Collections.addAll(cmd, "--mode", geom[0] + "x" + geom[1]);
                } else if (display != null) {
                    Collections.addAll(cmd, "--mode", display.mode());
                } else if (device != Device.WATCH) {
                    int[] panel = panel(home);
                    if (panel != null)
                        Collections.addAll(cmd, "--mode", panel[0] + "x" + panel[1]);
                }
                if (a.probe != Probe.SERVICES) Collections.addAll(cmd, "--display", libs + "/libidroidrelay.so");
                cmd.add(SOCKET);
                long from = log.length();
                Process p = launch(cmd, dir, log, a.small);
                // It listens once it has its device: a moment where there is one.
                if (listens(p, log, from, SOCKET)) {
                    Log.i(TAG, "the GPU's host is up (" + a.name() + ", " + a.probe + ")");
                    remember(c, home, a, !timedOut);
                    if (beforeOptions != null && !prepDone) {
                        beforeOptions.run();
                        prepDone = true;
                    }
                    if (device == Device.PHONE || device == Device.PAD) {
                        try {
                            File root = new File(home, "root");
                            if (device == Device.PHONE && (a.probe == Probe.SERVICES || a.probe == Probe.APPS))
                                PosterCache.refresh(root);
                            else PosterCache.refreshEmpty(root);
                        } catch (IOException e) {
                            Log.w(TAG, "cannot refresh wallpaper thumbnails", e);
                        }
                    }
                    boolean cam = enableCamera && !a.adapt;
                    if (a.probe == Probe.SERVICES)
                        return serviceOptions(home, true, device == Device.PHONE && cam);
                    List<String> o = options(c, home, a.small, cam);
                    if (a.probe == Probe.APPS) Collections.addAll(o, "--gpu-not", "backboardd");
                    return o;
                }
                if (p.isAlive()) timedOut = true;
                boolean ended = end(p);
                Log.w(TAG, "the GPU's host did not start with " + a.name());
                // One that has not ended may still hold the socket: no other is tried.
                if (!ended) break;
            }
            Log.w(TAG, "no GPU's host (files/gpu-host.log): drawing on the CPU");
        } catch (IOException | InterruptedException e) {
            Log.w(TAG, "no GPU's host: drawing on the CPU", e);
        }
        return Collections.emptyList();
    }

    static boolean needsIdentityPanel(Device device, PhoneDisplay display) {
        return device != Device.MAC && device != Device.WATCH && display == null;
    }

    private static boolean hasCameraProvider(File home) {
        return new File(home, "root/System/Library/MediaCapture/ISP.mediacapture").isFile();
    }

    static List<String> serviceOptions(File home, boolean restricted, boolean enableCamera) {
        List<String> options = new ArrayList<>();
        Collections.addAll(options, "--gpu", SOCKET);
        // An earlier boot may have installed the ISP. Leave its files intact.
        // IOKit omits the camera if cameracaptured cannot use the GPU.
        boolean capture = enableCamera && hasCameraProvider(home);
        if (restricted) {
            Collections.addAll(options, "--gpu-only", "MercuryPosterExtension", "--gpu-only", "CollectionsPoster");
            if (capture) Collections.addAll(options, "--gpu-only", "cameracaptured");
        } else if (!capture) {
            Collections.addAll(options, "--gpu-not", "cameracaptured");
        }
        return options;
    }

    /**
     * EXPERIMENTAL: works through an experimental driver (e.g. PanVK on Mali).
     * APPS: for the apps alone, the window server compositing on the CPU.
     * SERVICES: built-in wallpapers (and camera on iPhone) use the GPU, the rest draws on the CPU.
     */
    enum Probe {
        YES, EXPERIMENTAL, APPS, SERVICES, NO_HOST, REFUSED;

        // Accelerating these services does not change scrolling or app rendering.
        boolean cpuRendering() {
            return this == SERVICES || this == NO_HOST || this == REFUSED;
        }
    }

    /**
     * Can this device's GPU draw for iOS? The host is started as a boot starts it (without
     * the display, on a socket of its own) and asked nothing: it listens once the library
     * has taken the device. With the device's driver, then bundled Mesa drivers where the
     * package carries them. A few seconds; not on the main thread.
     */
    static Probe probe(Context c) {
        if (!supportsHost()) return Probe.NO_HOST;
        File host = new File(c.getApplicationInfo().nativeLibraryDir, HOST);
        if (!host.exists()) return Probe.NO_HOST;
        File home = Kernel.home(c);
        File dir = new File(home, "gpu"), log = new File(home, "gpu-probe.log");
        new File(dir, "tmp").mkdirs();
        log.delete();
        try {
            boolean timedOut = false;
            for (Attempt a : attempts(c, home, Device.current(c))) {
                List<String> cmd = a.command(c, host);
                Collections.addAll(cmd, "-v", SOCKET + "-probe");
                long from = log.length();
                Process p = launch(cmd, dir, log, a.small);
                boolean up = listens(p, log, from, SOCKET + "-probe");
                if (!up && p.isAlive()) timedOut = true;
                boolean ended = end(p);
                if (up) {
                    remember(c, home, a, !timedOut);
                    return a.probe;
                }
                if (!ended) break;
            }
            Log.w(TAG, "the GPU's host did not start (files/gpu-probe.log)");
        } catch (IOException | InterruptedException e) {
            Log.w(TAG, "the GPU's host did not start", e);
        }
        return Probe.REFUSED;
    }

    /** The setup probe and the actual boot must agree about which processes can use Metal. */
    static final class Attempt {
        final Driver driver;
        final boolean small, adapt;
        final Probe probe;

        Attempt(Driver driver, boolean small, boolean adapt, Probe probe) {
            this.driver = driver;
            this.small = small;
            this.adapt = adapt;
            this.probe = probe;
        }

        List<String> command(Context c, File host) {
            List<String> cmd = new ArrayList<>();
            cmd.add(host.getPath());
            cmd.addAll(driver(c, driver));
            if (adapt) cmd.add("--adapt");
            return cmd;
        }

        String name() {
            return driver.label + (adapt ? " through the 1.3 adapter" : "");
        }

        String mode() {
            return adapt ? "adapt" : small ? "small" : "";
        }
    }

    private static List<Attempt> attempts(Context c, File home, Device device) {
        boolean shim = new File(c.getApplicationInfo().nativeLibraryDir, SHIM).isFile();
        boolean appsOnly = device != Device.MAC && new File(home, "gpu-apps-only").exists();
        List<Attempt> order = attempts(device, drivers(c, home), shim, appsOnly, cpuAllowed(c, home));
        if (home != null)
            promoteRemembered(order, Kernel.lines(new File(home, DRIVER)), stamp(c));
        return order;
    }

    /** Without the attempts that leave iOS drawn on the CPU (a host for the wallpapers alone), unless allowed. */
    static List<Attempt> attempts(Device device, List<Driver> drivers, boolean shim, boolean appsOnly, boolean cpu) {
        List<Attempt> order = attempts(device, drivers, shim, appsOnly);
        if (!cpu) order.removeIf(a -> a.probe.cpuRendering());
        return order;
    }

    static void promoteRemembered(List<Attempt> order, List<String> record, String currentStamp) {
        if (order.isEmpty() || record.size() < 3 || !currentStamp.equals(record.get(1))) return;
        String savedDriver = record.get(0), savedMode = record.get(2);
        if (savedMode.isEmpty() || !order.get(0).driver.id.equals(savedDriver)) return;
        for (int i = 1; i < order.size(); i++) {
            Attempt a = order.get(i);
            if (a.driver.id.equals(savedDriver) && a.mode().equals(savedMode)) {
                order.remove(i);
                order.add(0, a);
                return;
            }
        }
    }

    static List<Attempt> attempts(Device device, List<Driver> drivers, boolean shim, boolean appsOnly) {
        List<Attempt> order = new ArrayList<>();
        for (Driver driver : drivers) {
            Probe mode = driver == Driver.PANVK ? Probe.EXPERIMENTAL : Probe.YES;
            order.add(new Attempt(driver, false, false, appsOnly ? Probe.APPS : mode));
        }
        // Try the system driver with the adapter before settling for a services-only
        // phone boot. The small floor cannot promise the iOS compositor's blends.
        if (shim && device == Device.PHONE)
            order.add(new Attempt(Driver.SYSTEM, true, true, Probe.APPS));
        for (Driver driver : drivers) {
            if (device == Device.WATCH)
                order.add(new Attempt(driver, true, false, Probe.APPS));
            else if (driver == Driver.PANVK)
                order.add(new Attempt(driver, true, false, appsOnly ? Probe.APPS : Probe.EXPERIMENTAL));
            else if (device == Device.PHONE)
                order.add(new Attempt(driver, true, false, Probe.SERVICES));
        }
        if (shim && device != Device.PHONE)
            order.add(new Attempt(Driver.SYSTEM, true, true, device == Device.MAC ? Probe.YES : Probe.APPS));
        // Keep the iPad's app-capable attempts first. Without Metal the default
        // Mercury wallpaper stays black even when the CPU draws the Home Screen.
        if (device == Device.PAD)
            order.add(new Attempt(Driver.SYSTEM, true, false, Probe.SERVICES));
        return order;
    }

    private static boolean hasDriver(Context c, Driver drv) {
        if (drv == Driver.SYSTEM) return true;
        File libs = new File(c.getApplicationInfo().nativeLibraryDir);
        if (!new File(libs, SHIM).exists()) return false;
        String lib = drv == Driver.PANVK ? PANVK : TURNIP;
        return new File(libs, lib).exists();
    }

    /**
     * The drivers to try, in order: the device's own first, then bundled Mesa drivers
     * (Turnip, PanVK); whichever last succeeded with this package and system (or Turnip
     * when macOS lost the system GPU early) goes first.
     */
    private static List<Driver> drivers(Context c, File home) {
        List<Driver> available = new ArrayList<>();
        available.add(Driver.SYSTEM);
        if (hasDriver(c, Driver.TURNIP)) available.add(Driver.TURNIP);
        if (hasDriver(c, Driver.PANVK)) available.add(Driver.PANVK);
        DriverMode pref = DriverMode.current(c);
        if (pref == DriverMode.TURNIP && available.contains(Driver.TURNIP)) {
            available.remove(Driver.TURNIP);
            available.add(0, Driver.TURNIP);
            return available;
        }
        if (pref == DriverMode.SYSTEM) {
            return available;
        }
        String currentStamp = stamp(c);
        if (available.contains(Driver.TURNIP) && preferTurnip(home, currentStamp, Device.current(c))) {
            available.remove(Driver.TURNIP);
            available.add(0, Driver.TURNIP);
        } else if (home != null) {
            List<String> saved = Kernel.lines(new File(home, DRIVER));
            if (saved.size() >= 2 && currentStamp.equals(saved.get(1))) {
                for (Driver d : available) {
                    if (d.id.equals(saved.get(0))) {
                        available.remove(d);
                        available.add(0, d);
                        break;
                    }
                }
            }
        }
        return available;
    }

    static List<String> hostFlags(File home) {
        return Kernel.lines(new File(home, "gpu-host.args"));
    }

    static boolean preferTurnip(File home, String stamp, Device device) {
        return preferTurnip(home, stamp, device, prefersTurnipSoc());
    }

    static boolean preferTurnip(File home, String stamp, Device device, boolean preferSoc) {
        List<String> record = home != null ? Kernel.lines(new File(home, DRIVER))
                : java.util.Collections.emptyList();
        boolean stamped = record.size() >= 2 && stamp.equals(record.get(1));
        if (preferSoc && !stamped) return true;
        if (stamped && "turnip".equals(record.get(0))) return true;
        // The probe only creates a device. It can still be lost drawing the first
        // login frame. Check the previous boot's first 64 KiB before clearing it.
        return home != null && device == Device.MAC
                && stamped && "system".equals(record.get(0))
                && says(new File(home, "gpu-host.log"), 0, "(rt-device-lost)");
    }

    static boolean carriesTurnip(Context c) {
        return hasDriver(c, Driver.TURNIP);
    }

    private static List<String> driver(Context c, Driver drv) {
        List<String> o = new ArrayList<>();
        if (drv == Driver.SYSTEM) return o;
        String libs = c.getApplicationInfo().nativeLibraryDir;
        if (drv == Driver.PANVK) {
            Collections.addAll(o,
                    "--env", "IDROID_VULKAN_DRIVER_NAME=" + PANVK,
                    "--env", "PAN_I_WANT_A_BROKEN_VULKAN_DRIVER=1",
                    "--env", "MESA_VK_ENABLE_SUBMIT_THREAD=1",
                    "--driver", libs);
        } else {
            Collections.addAll(o, "--env", "IDROID_VULKAN_DRIVER_NAME=" + TURNIP);
            for (String env : TurnipMode.current(c).env) Collections.addAll(o, "--env", env);
            Collections.addAll(o, "--driver", libs);
        }
        return o;
    }

    static String formatRecord(Attempt a, String stamp, boolean persistMode) {
        String mode = persistMode ? a.mode() : "";
        return a.driver.id + "\n" + stamp + "\n" + (mode.isEmpty() ? "" : mode + "\n");
    }

    /** Records the attempt that took the device, with this package's and this system's stamp. */
    private static void remember(Context c, File home, Attempt a, boolean persistMode) {
        if (home == null) return;
        String record = formatRecord(a, stamp(c), persistMode);
        try (OutputStream out = new FileOutputStream(new File(home, DRIVER))) {
            out.write(record.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(TAG, "cannot record the GPU's driver", e);
        }
    }

    /** This package's install (its last update) and this system's build, the drivers' both. */
    private static String stamp(Context c) {
        long installed = 0;
        try {
            installed = c.getPackageManager().getPackageInfo(c.getPackageName(), 0).lastUpdateTime;
        } catch (android.content.pm.PackageManager.NameNotFoundException e) {
            Log.w(TAG, "no package info", e);
        }
        return installed + " " + android.os.Build.FINGERPRINT;
    }

    /**
     * Ends a host that did not take the device, and waits for it, so that its socket is free for
     * the next: SIGTERM first, which ends a host that has not started at once (gpu-host.cpp,
     * exit_on_sigterm), then SIGKILL after 3 s, waited for 3 s more. False where it has not ended
     * then (inside a call to the GPU's driver, which a SIGKILL waits for): its socket may still be
     * taken, and the caller tries no other host, so that iOS boots on the CPU without waiting.
     */
    private static boolean end(Process p) throws InterruptedException {
        p.destroy();
        if (p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) return true;
        p.destroyForcibly();
        return p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS);
    }

    /** The host started in `dir`, its output added to `log`, its caches (compiled pipelines) under HOME. */
    private static Process launch(List<String> cmd, File dir, File log, boolean small) throws IOException {
        File mesaCache = new File(dir, ".cache/mesa");
        mesaCache.mkdirs();
        ProcessBuilder b = new ProcessBuilder(cmd)
                .directory(dir)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(log));
        b.environment().put("HOME", dir.getPath());
        b.environment().put("XDG_CACHE_HOME", new File(dir, ".cache").getPath());
        b.environment().put("MESA_SHADER_CACHE_DIR", mesaCache.getPath());
        b.environment().put("MESA_SHADER_CACHE_MAX_SIZE", "512M");
        if (small) b.environment().put("M2V_SMALL_FLOOR", "1");
        b.environment().put("TMPDIR", new File(dir, "tmp").getPath());
        return b.start();
    }

    /**
     * Whether the host listens on `socket` within 15 s, once it has its device, and is still
     * running then. A host that ends, even after saying it listens, or a driver the library
     * refuses (which it says, and then ends), is no. `from`: the log's length before the host
     * started, so that only its own output counts, however fast it comes.
     */
    private static boolean listens(Process p, File log, long from, String socket)
            throws InterruptedException {
        String ready = "gpu-host: listening on " + socket + "\n";
        return BootWait.await(p, 15, () -> says(log, from, ready));
    }

    /**
     * The panel the guest draws, from the identity the firmware's preparation wrote
     * (kernel/identity.cpp), or null where there is none or it is the default's.
     */
    private static int[] panel(File home) {
        int w = 0, h = 0;
        for (String line : Kernel.lines(new File(home, "root/System/Library/Caches/idroid/identity"))) {
            try {
                if (line.startsWith("panel_width=")) w = Integer.parseInt(line.substring(12).trim());
                else if (line.startsWith("panel_height=")) h = Integer.parseInt(line.substring(13).trim());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return w > 0 && h > 0 ? new int[]{w, h} : null;
    }

    /** The probe's own log, kept short enough to read and paste from the setup screen. */
    static String probeDetail(Context c, Probe outcome) {
        StringBuilder detail = new StringBuilder();
        // NO_HOST did not run the host or replace a log left by an earlier probe.
        if (outcome != Probe.NO_HOST) {
            File log = new File(Kernel.home(c), "gpu-probe.log");
            try (RandomAccessFile r = new RandomAccessFile(log, "r")) {
                byte[] b = new byte[(int) Math.min(r.length(), 65536)];
                r.readFully(b);
                for (String line : new String(b, java.nio.charset.StandardCharsets.UTF_8).split("\n")) {
                    line = line.trim();
                    if (!line.contains("the device is below the runtime floor: it lacks")
                            && !line.contains("the device is below the runtime's floor: it lacks")
                            && !line.startsWith("gpu-host:")
                            && !line.startsWith("vulkan_adapt:")
                            && !line.startsWith("libidroid_vulkan:")) continue;
                    int limit = Math.min(1024, 4096 - detail.length() - (detail.length() > 0 ? 1 : 0));
                    if (limit < 2) break;
                    if (detail.length() > 0) detail.append('\n');
                    detail.append(line.length() > limit ? line.substring(0, limit - 1) + "…" : line);
                    if (detail.length() >= 4096) break;
                }
            } catch (IOException e) {
                // A missing or unreadable log is a finding too, not another probe.
            }
        }
        return outcome.name() + "\n" + (detail.length() == 0
                ? c.getString(R.string.gpu_detail_missing) : detail.toString());
    }

    /** What scripts/boot-gpu.sh gives ikernel, and why, is said there. */
    private static List<String> options(Context c, File home, boolean small, boolean enableCamera) {
        List<String> o = serviceOptions(home, false, enableCamera);
        if (Device.current(c) != Device.MAC) {
            Collections.addAll(o, "--system-env", "CA_DISABLE_PRECOMPILED_PIPELINES=1",
                    "--system-env", "CA_DISABLE_COMPRESSED_CG_IMAGES=1");
        }
        Collections.addAll(o, "--system-env", "RB_DISABLE_GPU=1",
                "--system-env", "CA_DISABLE_COMPUTE_BLUR=1",
                "--system-env", "CA_DISABLE_BACKDROP_COMPUTE=1",
                "--system-env", "CA_DISABLE_COMPUTE_COPY_BASE_MIP=1",
                "--system-env", "CA_DISABLE_COMPUTE_DOWNSAMPLE_BLUR=1");
        // iOS draws as often as this screen refreshes, up to the rate the system allows.
        // The fastest advertised mode can be above that (a 165 Hz mode on a panel capped
        // at 120 Hz): asking for it makes SurfaceFlinger repeat and drop frames unevenly.
        // Sampled at boot, this fixes the guest's beat for the session: kernel/main.cpp
        // takes it from --refresh into the guest's environment once, and nothing can
        // change it short of a reboot. The boot rate ignores battery saver: capping it
        // at 60 Hz under saver would latch the guest there for the whole session.
        // PanelView caps only its own window and layer requests at 60 Hz while saver
        // is on, and lets them back to the guest's rate when saver goes off. While
        // saver is on the guest may pace above the 60 Hz panel until saver turns off.
        // Settings' refresh rate lowers that rate, for this boot, the same way: the guest then
        // paces its frames at the limit and PanelView asks the panel for its reported rate.
        // Keep 60 Hz on small-floor GPUs (e.g. 2-core Mali-G57) so high-refresh panels do not saturate them.
        float allowed = allowedRate(c, small);
        int limit = RefreshMode.current(c).hz;
        if (limit > 0 && allowed > limit) allowed = limit;
        if (allowed >= 10) Collections.addAll(o, "--refresh", String.valueOf(Math.round(allowed)));
        return o;
    }

    /**
     * The refresh rate Settings gives iOS from the next boot: as fast as the screen allows, or
     * lowered to 60 or 30 Hz (steadier motion and less battery; the least work for a slow
     * processor). The one source of the guest's --refresh, with allowedRate.
     */
    enum RefreshMode {
        AUTO(R.string.settings_refresh_auto, R.string.settings_refresh_auto_detail, 0),
        HZ60(R.string.settings_refresh_60, R.string.settings_refresh_60_detail, 60),
        HZ30(R.string.settings_refresh_30, R.string.settings_refresh_30_detail, 30);

        private static final String PREF = "refresh_mode";
        /** The earlier "Limit to 60 Hz" switch: still read, so that a person who set it keeps it. */
        private static final String LEGACY_CAP_60 = "cap-60hz";
        final int label;
        final int detail;
        /** The limit in Hz; 0 for none. */
        final int hz;

        RefreshMode(int label, int detail, int hz) {
            this.label = label;
            this.detail = detail;
            this.hz = hz;
        }

        static RefreshMode current(Context c) {
            android.content.SharedPreferences prefs = c.getSharedPreferences("panel", Context.MODE_PRIVATE);
            String saved = prefs.getString(PREF, null);
            if (saved == null) return prefs.getBoolean(LEGACY_CAP_60, false) ? HZ60 : AUTO;
            try { return valueOf(saved); }
            catch (IllegalArgumentException e) { return AUTO; }
        }

        void save(Context c) {
            c.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putString(PREF, name()).apply();
        }
    }

    /**
     * ikernel's --refresh for a boot that draws on the CPU, where options() is not used: the
     * limit where it is under what the screen allows, otherwise 0, nothing to pass.
     */
    static int limitedRate(Context c) {
        int limit = RefreshMode.current(c).hz;
        return limit > 0 && allowedRate(c, false) > limit ? limit : 0;
    }

    /**
     * The rate the active macOS or default display may refresh at: for macOS with a
     * connected presentation display, uses that external display's active mode rate
     * (capped at 60 Hz under battery saver); otherwise uses DEFAULT_DISPLAY's highest
     * mode at its current resolution at or under the peak the system allows (`saver`:
     * capped at 60 Hz). 0 with no display.
     */
    static float allowedRate(Context c, boolean saver) {
        Display d = Device.current(c) == Device.MAC ? MacExternalDisplay.pickDisplay(c) : null;
        boolean external = d != null;
        if (d == null) {
            DisplayManager dm = c.getSystemService(DisplayManager.class);
            d = dm != null ? dm.getDisplay(Display.DEFAULT_DISPLAY) : null;
        }
        if (d == null) return 0;
        Display.Mode now = d.getMode();
        if (now == null) return 0;
        float active = now.getRefreshRate();
        if (external) return saver ? Math.min(active, 60f) : active;
        float peak = Settings.System.getFloat(c.getContentResolver(), "peak_refresh_rate", 0);
        if (saver) peak = Math.min(peak == 0 ? 60 : peak, 60);
        float allowed = 0;
        // No known cap (no setting): keep the fastest mode at this resolution, as
        // before. With a cap but no mode fitting under it, clamp to the cap.
        for (Display.Mode m : d.getSupportedModes())
            if (m.getPhysicalWidth() == now.getPhysicalWidth()
                    && m.getPhysicalHeight() == now.getPhysicalHeight()
                    && (peak == 0 || m.getRefreshRate() <= peak + 1))
                allowed = Math.max(allowed, m.getRefreshRate());
        if (allowed == 0) allowed = peak == 0 ? active : Math.min(active, peak);
        return allowed;
    }

    /** An APK reinstall can change all the timestamps without changing any GPU code. */
    private static void invalidateStaleCache(Context c, File dir, File host, File bundleDst) {
        File bundleBin = new File(bundleDst, "reims-graphics");
        if (!bundleBin.exists()) bundleBin = new File(bundleDst, "Contents/MacOS/reims-graphics");
        File apk = new File(c.getApplicationInfo().sourceDir);
        String fp = "v2|" + apk.getPath() + "|" + apk.length() + ":" + apk.lastModified()
                + "|" + host.length() + ":" + host.lastModified()
                + "|" + bundleBin.length() + ":" + bundleBin.lastModified()
                + "|" + Build.FINGERPRINT;
        File marker = new File(dir, ".cache-version");
        List<String> prev = Kernel.lines(marker);
        if (prev.size() == 2 && fp.equals(prev.get(0))) return;
        String key = null;
        try {
            key = GpuCacheKey.content(host, bundleBin, Build.FINGERPRINT);
        } catch (IOException e) {
            Log.w(TAG, "cannot verify GPU cache compatibility", e);
        }
        if (key == null || prev.size() != 2 || !key.equals(prev.get(1))) {
            marker.delete();
            File cacheDir = new File(dir, ".cache");
            File rt = new File(cacheDir, "reims-vgpu-rt"), mesa = new File(cacheDir, "mesa");
            deleteTree(rt);
            deleteTree(mesa);
            if (key == null || rt.exists() || mesa.exists()) return;
        }
        try (FileOutputStream out = new FileOutputStream(marker)) {
            out.write((fp + "\n" + key + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(TAG, "cannot write gpu cache version marker", e);
        }
    }

    private static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        if (!Files.isSymbolicLink(f.toPath())) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File child : children) deleteTree(child);
            }
        }
        f.delete();
    }

    /** The bundle's files (those under `from` in the package) into `to`, where they differ; false where the package has none. */
    private static boolean installBundle(Context c, String from, File to) throws IOException {
        File stamp = BundleAssets.stampFile(new File(c.getFilesDir(), "bundle-stamps"), from, to);
        return BundleAssets.install(
                new File(c.getApplicationInfo().sourceDir), from, to, false, GuestFiles::chmod, stamp) > 0;
    }

    /** Whether `log`, from byte `from` on (its first 64 KiB of that), says `what`. */
    private static boolean says(File log, long from, String what) {
        try (RandomAccessFile r = new RandomAccessFile(log, "r")) {
            r.seek(Math.min(from, r.length()));
            byte[] b = new byte[(int) Math.min(r.length() - r.getFilePointer(), 65536)];
            r.readFully(b);
            return new String(b, java.nio.charset.StandardCharsets.ISO_8859_1).contains(what);
        } catch (IOException e) {
            return false;
        }
    }
}
