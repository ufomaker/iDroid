// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * The logs, for a problem's report: one ZIP archive, shared with what the user picks (the
 * settings' "share the logs", SettingsActivity), through LogProvider. In it: this device and
 * app (SettingsActivity.device), what files/ holds, ikernel's log and those of the GPU's host
 * and the firmware's preparation, the debugging files beside them, this app's logcat and iOS's
 * crash reports. A log is its last LOG_TAIL bytes: ikernel's grows for as long as iOS runs.
 */
final class LogShare {
    private static final long LOG_TAIL = 16L << 20, LOGCAT_TAIL = 4L << 20, CRASH_TAIL = 1L << 20;
    private static final int CRASH_REPORTS = 30;
    private static final String[] LOGS = {"ikernel.log", "gpu-host.log", "gpu-probe.log", "fwprep.log", "fwprep-job.log", "fwprep-registry.log", "root/private/var/tmp/sapd.log", "root/private/var/tmp/hakios.log"};
    private static final String[] SETTINGS = {"ikernel.args", "ikernel.run", "gpu-host.args"};
    private static final String[] CRASH_DIRS = {
        "root/private/var/mobile/Library/Logs/CrashReporter", "root/private/var/root/Library/Logs/CrashReporter",
    };

    private LogShare() {}

    /** Writes the archive (on a thread of the caller's: it reads megabytes) and returns it. */
    static File collect(Context c) throws IOException {
        return archive(LogProvider.dir(c), out -> {
            File home = Kernel.home(c);
            text(out, "device.txt", "Collected " + new Date() + "\n\n" + SettingsActivity.device(c)
                    + "- Saved IPv4 default route: " + NetworkSummary.ipv4(new File(home, "network-v4"))
                    + "\n\n" + listing(home));
            for (String name : LOGS) tail(out, name, new File(home, name), LOG_TAIL);
            for (String name : SETTINGS) tail(out, name, new File(home, name), LOG_TAIL);
            tail(out, PREVIOUS, new File(home, PREVIOUS), PREVIOUS_BYTES);
            logcat(out);
            for (String d : CRASH_DIRS) crashReports(out, new File(home, d));
        });
    }

    // A small, editable alternative to an archive. No logcat, crash reports or file listing.
    static String excerpt(Context c) {
        File home = Kernel.home(c);
        StringBuilder text = new StringBuilder(SettingsActivity.device(c));
        appendExcerpt(text, new File(home, "gpu-probe.log"), 8192);
        appendExcerpt(text, new File(home, "ikernel.log"), 24576);
        return text.toString();
    }

    // At most 100 lines per file. Read one extra byte to recognize an exact line boundary.
    static void appendExcerpt(StringBuilder text, File file, int limit) {
        if (!file.isFile()) return;
        try (RandomAccessFile r = new RandomAccessFile(file, "r")) {
            long end = r.length(), start = Math.max(0, end - limit - 1);
            byte[] buf = new byte[(int) (end - start)];
            r.seek(start);
            r.readFully(buf);
            int first = buf.length;
            int lines = 0;
            while (first > 0) {
                if (buf[--first] == '\n' && first < buf.length - 1 && ++lines == 100) {
                    first++;
                    break;
                }
            }
            if (first == 0 && buf.length > limit) {
                while (first < buf.length && buf[first++] != '\n') {}
            }
            if (first < buf.length) {
                text.append("\n--- ").append(file.getName()).append(" ---\n")
                        .append(new String(buf, first, buf.length - first, java.nio.charset.StandardCharsets.UTF_8));
            }
        } catch (IOException ignored) {
            // A missing or truncated log does not prevent sharing the other one.
        }
    }

    interface Contents {
        void write(ZipOutputStream out) throws IOException;
    }

    private static File lastArchive;  // break ties on filesystems with coarse modification times

    // A recipient may still be opening the previous URI. Serialize collectors across
    // activity recreations, never reuse a name and rotate only after a successful close.
    static synchronized File archive(File dir, Contents contents) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("no " + dir);
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date());
        File zip = File.createTempFile("idroid-logs-" + stamp + "-", ".zip", dir);
        try (ZipOutputStream out = new ZipOutputStream(new FileOutputStream(zip))) {
            contents.write(out);
        } catch (IOException | RuntimeException e) {
            zip.delete();
            throw e;
        }
        File previous = null;
        File[] files = dir.listFiles();
        if (files != null) for (File f : files) {
            String name = f.getName();
            if (f.equals(zip) || !name.startsWith("idroid-logs-") || !name.endsWith(".zip")) continue;
            if (previous == null || f.equals(lastArchive)
                    || (!previous.equals(lastArchive) && f.lastModified() > previous.lastModified())) {
                if (previous != null) previous.delete();
                previous = f;
            } else {
                f.delete();
            }
        }
        lastArchive = zip;
        return zip;
    }

    static void shareSummary(Activity a, String text) {
        Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain")
                .putExtra(Intent.EXTRA_TEXT, text);
        a.startActivity(Intent.createChooser(send, a.getString(R.string.exit_title)));
    }

    /** The share sheet, for an archive collect made. */
    static void share(Activity a, File zip) {
        android.net.Uri uri = LogProvider.uri(zip);
        Intent send = new Intent(Intent.ACTION_SEND)
                .setType("application/zip")
                .putExtra(Intent.EXTRA_STREAM, uri)
                .putExtra(Intent.EXTRA_SUBJECT, zip.getName())
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        send.setClipData(ClipData.newRawUri(zip.getName(), uri));  // the grant reaches the chooser's pick
        Intent chooser = Intent.createChooser(send, a.getString(R.string.settings_logs));
        // Not to iOS: InstallActivity takes ZIP files too.
        chooser.putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS,
                new android.content.ComponentName[] {new android.content.ComponentName(a, InstallActivity.class)});
        a.startActivity(chooser);
    }

    /**
     * What files/ holds, one level down: which debugging files are there, how big things are,
     * and when each file was last written. A log is not always this boot's: gpu-probe.log is
     * written by the first-run guide alone, so after an update it is still the older version's.
     */
    private static String listing(File home) {
        StringBuilder s = new StringBuilder("files/:\n");
        File[] files = home.listFiles();
        if (files == null) return s.append("  (cannot list)\n").toString();
        Arrays.sort(files);
        SimpleDateFormat time = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT);
        for (File f : files)
            s.append("  ").append(f.getName()).append(f.isDirectory() ? "/"
                    : "  " + f.length() + " bytes  " + time.format(new Date(f.lastModified()))).append('\n');
        return s.toString();
    }

    private static void text(ZipOutputStream out, String name, String text) throws IOException {
        out.putNextEntry(new ZipEntry(name));
        out.write(text.getBytes("UTF-8"));
        out.closeEntry();
    }

    /** A file's last bytes, with a line that says what was left out. */
    static void tail(ZipOutputStream out, String name, File f, long max) throws IOException {
        if (!f.isFile()) return;
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            long len = r.length(), from = Math.max(0, len - max);
            out.putNextEntry(new ZipEntry(name));
            if (from > 0) out.write(("[the first " + from + " of " + len + " bytes are left out]\n").getBytes("UTF-8"));
            // A boot can truncate the file and a running guest can keep appending.
            // Stop at EOF or the original end. Include the preceding byte in the scan
            // so a line starting exactly at the limit is kept.
            boolean skip = from > 0;
            long start = skip ? from - 1 : from;
            r.seek(start);
            byte[] buf = new byte[64 << 10];
            for (long left = len - start; left > 0; ) {
                int n = r.read(buf, 0, (int) Math.min(buf.length, left));
                if (n <= 0) break;
                left -= n;
                int i = 0;
                while (skip && i < n) skip = buf[i++] != '\n';
                if (i < n) out.write(buf, i, n - i);
            }
            out.closeEntry();
        } catch (IOException e) {
            out.closeEntry();  // (one unreadable file does not spoil the rest)
        }
    }

    private static final String PREVIOUS = "ikernel.previous.log";
    private static final int PREVIOUS_BYTES = 64 * 1024;

    // ProcessBuilder truncates ikernel.log even if the user only reopens the app to
    // share a failure. Keep one bounded tail per device, never a growing log history.
    static void beforeBoot(File home) {
        File previous = new File(home, PREVIOUS);
        File tmp = null;
        try (RandomAccessFile in = new RandomAccessFile(new File(home, "ikernel.log"), "r")) {
            long end = in.length();
            long start = Math.max(0, end - PREVIOUS_BYTES);
            in.seek(start == 0 ? 0 : start - 1);
            int preceding = start == 0 ? '\n' : in.read();
            byte[] data = new byte[(int) (end - start)];
            in.readFully(data);
            int offset = 0;
            if (preceding != '\n') {
                while (offset < data.length && data[offset++] != '\n') {}
            }
            if (offset == data.length) {
                previous.delete();
                return;
            }
            tmp = File.createTempFile("previous-boot-", ".tmp", home);
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(data, offset, data.length - offset);
            }
            if (!tmp.renameTo(previous)) previous.delete();
            else tmp = null;
        } catch (IOException ignored) {
            // First boot, or no space. Never mislabel an older boot or block startup.
            previous.delete();
        } finally {
            if (tmp != null) tmp.delete();
        }
    }

    /** This app's own log lines (an app reads no one else's), the last LOGCAT_TAIL bytes of them. */
    private static void logcat(ZipOutputStream out) throws IOException {
        Process p;
        try {
            p = new ProcessBuilder("logcat", "-d", "-v", "threadtime").redirectErrorStream(true).start();
        } catch (IOException e) {
            text(out, "logcat.txt", "logcat did not start: " + e + "\n");
            return;
        }
        // Read it all, keeping the end: a ring of LOGCAT_TAIL bytes.
        byte[] ring = new byte[(int) LOGCAT_TAIL];
        long total = 0;
        try (InputStream in = p.getInputStream()) {
            byte[] buf = new byte[64 << 10];
            for (int n; (n = in.read(buf)) > 0; total += n)
                for (int i = 0; i < n; ) {
                    int at = (int) ((total + i) % ring.length), k = Math.min(n - i, ring.length - at);
                    System.arraycopy(buf, i, ring, at, k);
                    i += k;
                }
        } finally {
            p.destroy();
        }
        out.putNextEntry(new ZipEntry("logcat.txt"));
        if (total <= ring.length) out.write(ring, 0, (int) total);
        else {
            int at = (int) (total % ring.length);
            out.write(ring, at, ring.length - at);
            out.write(ring, 0, at);
        }
        out.closeEntry();
    }

    /** The newest of iOS's crash reports in a directory. */
    private static void crashReports(ZipOutputStream out, File dir) throws IOException {
        File[] files = dir.listFiles(File::isFile);
        if (files == null || files.length == 0) return;
        Arrays.sort(files, (x, y) -> Long.compare(y.lastModified(), x.lastModified()));
        String prefix = "crash/" + dir.getParentFile().getParentFile().getParentFile().getName() + "/";  // mobile/, root/
        for (int i = 0; i < Math.min(files.length, CRASH_REPORTS); i++)
            tail(out, prefix + files[i].getName(), files[i], CRASH_TAIL);
    }
}
