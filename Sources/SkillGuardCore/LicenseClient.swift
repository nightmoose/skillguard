#if !MAC_APP_STORE
import Foundation

public enum LicenseActivationError: Error, LocalizedError, Equatable {
    case machineLimitExceeded(String)
    case invalidKey(String)
    case network(String)
    case malformedResponse

    public var errorDescription: String? {
        switch self {
        case .machineLimitExceeded(let message),
             .invalidKey(let message),
             .network(let message):
            return message
        case .malformedResponse:
            return "The license server returned an unexpected response. Please try again."
        }
    }
}

public struct LicenseActivationResponse: Sendable, Equatable {
    public let licenseKey: String
    public let activationToken: String

    public init(licenseKey: String, activationToken: String) {
        self.licenseKey = licenseKey
        self.activationToken = activationToken
    }
}

public enum LicenseClaimResult: Sendable, Equatable {
    case claimed(licenseKey: String, activationToken: String)
    case pending
    case alreadyClaimed
    case rateLimited
}

/// Talks to the nightmoose.com licensing API. Entirely excluded from the Mac App Store
/// target: the MAS build has no Stripe checkout, no claim polling, and no license nag.
public final class LicenseClient: @unchecked Sendable {
    public static let defaultBaseURL = URL(string: "https://www.nightmoose.com")!
    public static let stripePaymentLinkBase = "https://buy.stripe.com/00waEY0sP87T2Iv7Sl4Ja0f"

    public let baseURL: URL
    public let timeoutInterval: TimeInterval
    private let session: URLSession

    public init(
        baseURL: URL = LicenseClient.defaultBaseURL,
        session: URLSession? = nil,
        timeoutInterval: TimeInterval = 10.0
    ) {
        self.baseURL = baseURL
        self.timeoutInterval = timeoutInterval
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = timeoutInterval
            config.timeoutIntervalForResource = timeoutInterval
            config.httpShouldSetCookies = false
            config.httpCookieAcceptPolicy = .never
            config.urlCache = nil
            self.session = URLSession(configuration: config)
        }
    }

    /// Builds the Stripe Payment Link checkout URL, tagging the machine hash as
    /// `client_reference_id` so the server can auto-claim the license after payment.
    public static func checkoutURL(machineHash: String) -> URL {
        precondition(isURLSafeIdentifier(machineHash), "machineHash must be a URL-safe alphanumeric/dash/underscore string of <= 200 characters")
        var comps = URLComponents(string: stripePaymentLinkBase)!
        comps.queryItems = [URLQueryItem(name: "client_reference_id", value: machineHash)]
        return comps.url!
    }

    private static func isURLSafeIdentifier(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 200 else { return false }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        return value.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    public func activate(key: String, machineHash: String) async throws -> LicenseActivationResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("api/skillguard/activate"), timeoutInterval: timeoutInterval)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["key": key, "machine_hash": machineHash])

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw LicenseActivationError.network("Could not reach the license server. Check your connection and try again.")
        }

        guard let http = response as? HTTPURLResponse else {
            throw LicenseActivationError.malformedResponse
        }

        let json = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]

        switch http.statusCode {
        case 200:
            guard let activationToken = json["activation_token"] as? String else {
                throw LicenseActivationError.malformedResponse
            }
            let licenseKey = (json["key"] as? String) ?? (json["license_key"] as? String) ?? key
            return LicenseActivationResponse(licenseKey: licenseKey, activationToken: activationToken)
        case 403:
            let message = (json["error"] as? String) ?? (json["message"] as? String) ?? "This license has already been activated on the maximum number of Macs."
            throw LicenseActivationError.machineLimitExceeded(message)
        case 401:
            let code = (json["code"] as? String) ?? (json["error"] as? String)
            let message: String
            if code == "legacy_token_retired" || code == "retired_legacy_token" {
                message = "The 1.3.1 interim shared license has been retired. Enter your personal license key or email ai@nightmoose.com."
            } else {
                message = (json["error"] as? String) ?? (json["message"] as? String) ?? "That license key is invalid. Double-check it and try again."
            }
            throw LicenseActivationError.invalidKey(message)
        default:
            throw LicenseActivationError.malformedResponse
        }
    }

    public func claim(machineHash: String) async throws -> LicenseClaimResult {
        var request = URLRequest(url: baseURL.appendingPathComponent("api/skillguard/claim"), timeoutInterval: timeoutInterval)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["machine_hash": machineHash])

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw LicenseActivationError.network("Could not reach the license server. Check your connection and try again.")
        }

        guard let http = response as? HTTPURLResponse else {
            throw LicenseActivationError.malformedResponse
        }

        switch http.statusCode {
        case 200:
            guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let licenseKey = json["key"] as? String ?? json["license_key"] as? String,
                  let activationToken = json["activation_token"] as? String else {
                throw LicenseActivationError.malformedResponse
            }
            return .claimed(licenseKey: licenseKey, activationToken: activationToken)
        case 404:
            return .pending
        case 410:
            return .alreadyClaimed
        case 429:
            return .rateLimited
        default:
            throw LicenseActivationError.malformedResponse
        }
    }
}
#endif
