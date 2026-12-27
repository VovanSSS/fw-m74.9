package com.rusefi.m749;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.util.Arrays;
import java.util.function.Consumer;
import static com.rusefi.m749.M749Identification.bytes;

/** Explicit OEM option maintenance, separate from firmware upload. */
final class M749UsdPatcher {
    static final int SNAPSHOT = 0x2001A000, COMMAND = 0x2001B400, REPORT = 0x2001B440;
    static final int MCU = 0x70084540;
    static final String SHA256 = "c18b7049164767e4f1bdebb53020edea99f193bc6d977815dc9c5e832e5a048e";
    static final String SNAPSHOT_FILE = "usd-before.bin", REPORT_FILE = "inspection.bin";
    static final String ATTEMPT_FILE = "apply-requested.txt";

    enum Target {
        I862("I862BA02_w2309v4", M749TargetProfile.I865, 0xB167C266, 0xFFFF, 0x05FA),
        I835("I835GC02_w2349b1", M749TargetProfile.I832, 0x72BA8571, 0x5AA5, 0xFFFF);

        final String software;
        final M749TargetProfile loader;
        final int appCrc, fap, option;

        Target(String software, M749TargetProfile loader, int appCrc, int fap, int option) {
            this.software = software;
            this.loader = loader;
            this.appCrc = appCrc;
            this.fap = fap;
            this.option = option;
        }

        boolean matches(byte[] record) {
            return word(record, 9) == option && word(record, 10) == MCU &&
                    word(record, 11) == loader.bootCrc && word(record, 14) == appCrc;
        }

        String description() {
            return String.format("%s, loader %s %08X, application %08X, FAP=%04X, target EOPB0=%04X",
                    software, loader, loader.bootCrc, appCrc, fap, option);
        }
    }

    static final class Inspection {
        final Target target;
        final byte[] snapshot;

        private Inspection(Target target, byte[] snapshot) {
            this.target = target;
            this.snapshot = snapshot;
        }
    }

    private final M749Uploader.Connection connection;
    private final M749RamHelper helper;
    private final Consumer<String> out;

    M749UsdPatcher(M749Uploader.Connection connection, int stmin, Consumer<String> out) {
        this.connection = connection;
        this.helper = new M749RamHelper(connection, stmin);
        this.out = out;
    }

    static byte[] load() throws IOException {
        try (InputStream in = M749UsdPatcher.class.getResourceAsStream("/usd_patcher_2001ba00.bin")) {
            if (in == null) throw new IOException("Bundled USD patcher is missing");
            byte[] data = in.readAllBytes();
            if (data.length != 1952 || !FlashReadFile.hash(data).equals(SHA256)) {
                throw new IOException("Bundled USD patcher size/SHA-256 mismatch");
            }
            return data;
        }
    }

    static int crc(byte[] data) { return M749Image.crc32(data, data.length, -1); }
    static int word(byte[] data, int index) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getInt(index * 4);
    }

    static byte[] command(Target target, byte[] snapshot) throws IOException {
        if (snapshot.length != 4096) throw new IOException("A complete 4096-byte USD snapshot is required");
        ByteBuffer b = ByteBuffer.wrap(snapshot).order(ByteOrder.LITTLE_ENDIAN);
        int old = b.getShort(16) & 65535;
        if ((b.getShort(0) & 65535) != target.fap || (old != 0x00FF && old != target.option)) {
            throw new IOException(String.format("%s requires FAP=%04X and EOPB0=00FF or %04X",
                    target.software, target.fap, target.option));
        }
        for (int offset = 0; offset < snapshot.length; offset += 2) {
            int value = b.getShort(offset) & 65535;
            boolean reserved = offset == 0x12 || offset >= 0x1C && offset < 0x34 || offset >= 0x44 && offset < 0x4C;
            if (!reserved && value != 65535 && ((value >>> 8) ^ (value & 255)) != 255) {
                throw new IOException(String.format("Unsupported USD encoding at offset %03X", offset));
            }
        }
        ByteBuffer c = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        for (int v : new int[]{0x55445341, 1, crc(snapshot), old, target.option, 0xE7419B2C, 0x18BE64D3}) c.putInt(v);
        c.putInt(crc(Arrays.copyOf(c.array(), 28)));
        return c.array();
    }

    static void report(byte[] data) throws IOException {
        if (data.length != 64 || word(data, 0) != 0x55445352 || word(data, 1) != 1 ||
                word(data, 15) != crc(Arrays.copyOf(data, 60))) throw new IOException("Invalid USD report header/CRC");
    }

    static Inspection inspected(byte[] snapshot, byte[] data) throws IOException {
        report(data);
        for (Target target : Target.values()) {
            if (!target.matches(data)) continue;
            byte[] cmd = command(target, snapshot);
            if (word(data, 2) == 0 && word(data, 3) == 1 && word(data, 6) == crc(snapshot) &&
                    word(data, 8) == word(cmd, 3) && word(data, 12) == 0 && word(data, 13) == 0) {
                return new Inspection(target, snapshot);
            }
        }
        throw new IOException("USD inspection did not qualify this snapshot and target");
    }

    static Inspection readInspection(Path directory) throws IOException {
        return inspected(Files.readAllBytes(directory.resolve(SNAPSHOT_FILE)),
                Files.readAllBytes(directory.resolve(REPORT_FILE)));
    }

    static void saveNew(Path path, byte[] data) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer b = ByteBuffer.wrap(data);
            while (b.hasRemaining()) channel.write(b);
            channel.force(true);
        }
    }

    private byte[] query(byte[] q, byte[] prefix, long timeout) throws IOException, InterruptedException {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        byte[] r = connection.exchange(q, prefix, timeout);
        if (!UdsClient.startsWith(r, prefix)) throw new IOException("Unexpected USD maintenance response");
        return r;
    }

    private String identity(int did) throws IOException, InterruptedException {
        byte[] response = query(bytes(0x22, 0xF1, did), bytes(0x62, 0xF1, did), 5_000);
        return new String(response, 3, response.length - 3, java.nio.charset.StandardCharsets.US_ASCII).trim();
    }

    private Target requireApplication(Target expected) throws IOException, InterruptedException {
        byte[] session = query(bytes(0x22, 0xF1, 0x86), bytes(0x62, 0xF1, 0x86), 5_000);
        if (session.length != 4 || (session[3] != 1 && session[3] != 3 && session[3] != 0x60)) {
            throw new IOException("USD patcher requires the running OEM application; resident-loader launch is unavailable");
        }
        String software = identity(0x89);
        for (Target target : Target.values()) {
            if (!target.software.equals(software)) continue;
            if (expected != null && target != expected)
                throw new IOException("USD inspection is for " + expected.software + "; received " + software);
            if (target == Target.I835 && !identity(0x92).equals("8450111647"))
                throw new IOException("I835 USD maintenance requires ECU part 8450111647");
            out.accept("USD target: " + target.description());
            // The payload also computes both complete CRC domains before any USD mutation.
            helper.enterApplication(out);
            return target;
        }
        throw new IOException("Unsupported OEM application for USD maintenance: " + software);
    }

    private void stage(byte[] payload) throws IOException, InterruptedException {
        if (!Arrays.equals(payload, load())) throw new IOException("USD patcher integrity check failed");
        helper.writeRam(REPORT, new byte[64]);
        helper.writeRam(M749BootDiagnostic.ADDRESS, new byte[64]);
        helper.writeRam(0x2001BA00, payload);
    }

    private void launch(int entry) throws IOException, InterruptedException {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        byte[] prefix = bytes(0x71, 1, 0xF0, 0);
        byte[] reply = connection.exchangeLongRunning(
                bytes(0x31, 1, 0xF0, 0, entry >>> 24, entry >>> 16, entry >>> 8, entry), prefix, 60_000);
        if (!UdsClient.startsWith(reply, prefix)) throw new IOException("Unexpected USD routine response");
    }

    private byte[] stableRecord(int address, int size) throws IOException, InterruptedException {
        byte[] data = helper.readPatchRecord(address, size);
        if (!Arrays.equals(data, helper.readPatchRecord(address, size))) throw new IOException("USD inspection record changed during read");
        return data;
    }

    void inspect(Path directory, byte[] payload) throws IOException, InterruptedException {
        Target target = requireApplication(null);
        stage(payload);
        out.accept("Inspecting USD; no option erase or programming is requested");
        launch(0x2001BA00);
        helper.startInSession(out);
        byte[] record = stableRecord(REPORT, 64);
        report(record);
        if (word(record, 2) != 0) {
            saveNew(directory.resolve("inspection-rejected.bin"), record);
            throw new IOException(String.format("USD inspection rejected: status %02X, stage %d, offset %03X, "
                    + "EOPB0=%04X, destructive=%d. Result saved as inspection-rejected.bin; reader helper remains active.",
                    word(record, 2), word(record, 3), word(record, 4), word(record, 8), word(record, 12)));
        }
        byte[] snapshot = new byte[4096];
        for (int offset = 0; offset < snapshot.length; offset += 1024) {
            System.arraycopy(stableRecord(SNAPSHOT + offset, 1024), 0, snapshot, offset, 1024);
        }
        if (inspected(snapshot, record).target != target)
            throw new IOException("USD inspection target differs from the running application");
        saveNew(directory.resolve(SNAPSHOT_FILE), snapshot);
        saveNew(directory.resolve(REPORT_FILE), record);
        out.accept("USD inspection saved: " + directory + "; SHA-256 " + FlashReadFile.hash(snapshot));
        // All backup bytes are durable before this explicit return to the application.
        helper.reset();
        connection.pause(1_000);
        byte[] session = query(bytes(0x22, 0xF1, 0x86), bytes(0x62, 0xF1, 0x86), 5_000);
        if (session.length != 4 || session[3] != 1) throw new IOException("Inspection is saved, but OEM application return was not confirmed");
        out.accept("OEM application session 01 confirmed; inspection does not authorize apply");
    }

    int apply(Path directory, Inspection inspection, byte[] payload) throws IOException, InterruptedException {
        Target target = inspection.target;
        byte[] snapshot = inspection.snapshot;
        byte[] cmd = command(target, snapshot);
        if (Files.exists(directory.resolve(ATTEMPT_FILE))) throw new IOException("An apply attempt is already recorded; verify its outcome, do not replay it");
        requireApplication(target);
        stage(payload);
        helper.writeRam(COMMAND, cmd);
        // A durable marker prevents a second launch with the same inspection after an ambiguous outcome.
        saveNew(directory.resolve(ATTEMPT_FILE), ("snapshot.sha256=" + FlashReadFile.hash(snapshot) + "\npayload.sha256=" + SHA256 + "\n")
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        out.accept("Applying USD patch once. Keep power connected; do not reset or retry on a lost reply.");
        try {
            launch(0x2001BA04);
        } catch (UdsClient.Timeout e) {
            out.accept("Apply outcome unconfirmed. Successful apply resets into the loader without a final reply. "
                    + "Use --verify-usd-patch with this inspection directory; no launch was retried.");
            return 3;
        } catch (IOException | InterruptedException e) {
            out.accept("Apply request failed or was interrupted; outcome may be unknown. Do not replay or power-cycle; verify ECU state.");
            throw e;
        }
        // A returning payload has not performed the successful erase/restore/reset path.
        helper.startInSession(out);
        byte[] record = stableRecord(REPORT, 64);
        report(record);
        saveNew(directory.resolve("apply-return.bin"), record);
        if (word(record, 2) == 2 && word(record, 6) == crc(snapshot) && word(record, 8) == target.option &&
                word(cmd, 3) == target.option && target.matches(record) && word(record, 12) == 0 &&
                word(record, 13) == 0 && word(record, 3) == 1) {
            out.accept(String.format("EOPB0 already %04X; no USD erase. Reader helper remains active.", target.option));
            return 0;
        }
        throw new IOException(String.format("USD patch did not complete: status %02X; reader helper remains active", word(record, 2)));
    }

    void verify(Path directory, Inspection inspection) throws IOException, InterruptedException {
        Target target = inspection.target;
        byte[] snapshot = inspection.snapshot;
        if (word(command(target, snapshot), 3) == target.option)
            throw new IOException("Inspection already has the target EOPB0. No erase result is expected.");
        byte[] session = query(bytes(0x22, 0xF1, 0x86), bytes(0x62, 0xF1, 0x86), 5_000);
        if (session.length != 4 || session[3] != 2) throw new IOException("Verification requires the ECU already in loader session 02; no reset or session transition sent");
        M749ChecksumReader reader = new M749ChecksumReader(connection);
        reader.authenticate();
        if (reader.checkProfile() != target.loader) throw new IOException("Wrong loader for USD patch verification");
        byte[] record = new byte[64];
        for (int i = 0; i < record.length; i++) {
            boolean found = false;
            for (int candidate = 0; candidate < 256; candidate++) {
                if (reader.diagnosticByteMatches(M749BootDiagnostic.ADDRESS + i, candidate)) {
                    if (reader.diagnosticByteMatches(M749BootDiagnostic.ADDRESS + i, (candidate + 1) & 255))
                        throw new IOException("USD result accepted a wrong byte candidate");
                    record[i] = (byte) candidate; found = true; break;
                }
            }
            if (!found) throw new IOException("USD result changed during read");
        }
        report(record);
        byte[] expected = snapshot.clone();
        ByteBuffer.wrap(expected).order(ByteOrder.LITTLE_ENDIAN).putShort(16, (short) target.option);
        if (word(record, 2) != 1 || word(record, 3) != 6 || word(record, 6) != crc(snapshot) ||
                word(record, 7) != crc(expected) || word(record, 8) != 0x00FF ||
                !target.matches(record) || word(record, 12) != 1 || word(record, 13) != 0)
            throw new IOException("Retained USD report does not certify this patch; no reset or retry requested");
        out.accept("Checking every USD byte against the saved snapshot with only EOPB0 changed");
        for (int i = 0; i < expected.length; i++) {
            int value = expected[i] & 255;
            if (!reader.usdPatchByteMatches(M749UsdReader.BASE + i, value) ||
                    reader.usdPatchByteMatches(M749UsdReader.BASE + i, (value + 1) & 255))
                throw new IOException(String.format("USD verification failed at offset %03X", i));
            if ((i + 1) % 256 == 0) out.accept("USD verified: " + (i + 1) + "/4096 bytes");
        }
        // Recheck the complete record after the full-page comparison to reject a changing result.
        for (int i = 0; i < record.length; i++) {
            int value = record[i] & 255;
            if (!reader.diagnosticByteMatches(M749BootDiagnostic.ADDRESS + i, value) ||
                    reader.diagnosticByteMatches(M749BootDiagnostic.ADDRESS + i, (value + 1) & 255))
                throw new IOException("Retained USD report changed during verification");
        }
        saveNew(directory.resolve("verification.bin"), record);
        out.accept(String.format("Verified all 4096 USD bytes: EOPB0=%04X, FAP and other options preserved. ", target.option)
                + "The retained record matches this snapshot; its age is not established. Verification requested no reset or session change; the ECU may return to its default session on its own. Cold boot is not checked.");
    }
}
