import CryptoKit
import Foundation
#if canImport(IOKit)
import IOKit
#endif

/// Derives a stable, non-reversible per-machine identifier used for per-purchase
/// license binding. The raw IOPlatformUUID is read locally and is NEVER sent over
/// the network or written to logs — only its salted SHA-256 hash leaves the device.
public enum MachineIdentity {
    public static let salt = "nightmoose.skillguard.machine.v1:"

    /// Reads the host's IOPlatformUUID directly from IOKit. Returns nil if unavailable
    /// (e.g. running in a sandboxed test environment without IOKit access).
    public static func readPlatformUUID() -> String? {
        #if canImport(IOKit)
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }

        guard let cfValue = IORegistryEntryCreateCFProperty(
            service,
            kIOPlatformUUIDKey as CFString,
            kCFAllocatorDefault,
            0
        ) else {
            return nil
        }
        return cfValue.takeRetainedValue() as? String
        #else
        return nil
        #endif
    }

    /// Computes SHA-256(salt + uppercased/trimmed rawUUID) as a 64-char lowercase hex string.
    public static func hashMachineUUID(_ rawUUID: String) -> String {
        let normalized = rawUUID.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let payload = Data((salt + normalized).utf8)
        let digest = SHA256.hash(data: payload)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Deterministic fallback used only when IOKit is unavailable (e.g. sandboxed test runners),
    /// so the app still produces a stable identifier rather than crashing or sending nothing.
    private static let fallbackUUID = "00000000-0000-0000-0000-000000000000"

    public static func currentMachineHash(provider: () -> String? = readPlatformUUID) -> String {
        let rawUUID = provider() ?? fallbackUUID
        return hashMachineUUID(rawUUID)
    }
}
