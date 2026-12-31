// Updates der App: nach der neuesten Fassung fragen, laden, prüfen und bereitlegen. Eingesetzt wird sie beim Beenden, siehe DarkPulse.swift.
//
// Vertraut wird allein der Signatur. Der öffentliche Schlüssel steckt in der installierten App, der geheime liegt als Secret bei GitHub.
// Wer das Netz oder die Dateien eines Releases austauscht, kann höchstens ein Update verhindern. Wer in das Repository schreiben darf, kann auch signieren.
import AppKit
import CryptoKit

struct UpdateError: LocalizedError {
    let errorDescription: String?
    init(_ de: String, _ en: String) { errorDescription = t(de, en) }
}

/// 2.10.0 ist neuer als 2.9.1. Vorabversionen bietet GitHub unter „latest“ nicht an, eine installierte gilt als älter als ihre fertige.
struct Version: Comparable {
    let text: String, parts: [Int]
    init?(_ text: String) {
        let bare = text.hasPrefix("v") ? String(text.dropFirst()) : text
        guard bare.range(of: #"^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(-[0-9A-Za-z.-]{1,40})?$"#, options: .regularExpression) != nil else { return nil }
        self.text = bare
        parts = bare.prefix { $0 != "-" }.split(separator: ".").map { Int($0)! } + [bare.contains("-") ? 0 : 1]
    }
    static func < (a: Version, b: Version) -> Bool { a.parts.lexicographicallyPrecedes(b.parts) }
    static func == (a: Version, b: Version) -> Bool { a.parts == b.parts }
}

final class Updater: NSObject, URLSessionDownloadDelegate {
    static let project = "bl0rb/DarkPulse"
    static let feed = "https://api.github.com/repos/\(project)/releases/latest"
    static let files = "https://github.com/\(project)/releases/download"
    static let limit: Int64 = 400_000_000
    static let installed = Version(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "") ?? Version("0.0.0")!
    static func notes(_ version: Version) -> URL { URL(string: "https://github.com/\(project)/releases/tag/v\(version.text)")! }

    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
    private var progress: ((Double) -> Void)?, download: CheckedContinuation<URL, Error>?, task: URLSessionDownloadTask?
    private let lock = NSLock()

    /// Neuere Fassung oder nil. Die Anfrage enthält nichts über diese Installation.
    func latest() async throws -> Version? {
        var request = URLRequest(url: URL(string: Self.feed)!, timeoutInterval: 20)
        request.setValue("DarkPulse", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200, let answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let found = Version(answer["tag_name"] as? String ?? "") else {
            throw UpdateError("GitHub hat keine brauchbare Antwort geliefert.", "GitHub did not return a usable answer.")
        }
        return found > Self.installed ? found : nil
    }

    /// Hier steht die App so, dass sie sich ersetzen lässt. Vom DMG aus oder in einem fremden Ordner geht das nicht.
    static func place() throws -> URL {
        let app = Bundle.main.bundleURL, folder = app.deletingLastPathComponent()
        let fixed = (try? app.resourceValues(forKeys: [.volumeIsReadOnlyKey]))?.volumeIsReadOnly == true || app.path.contains("/AppTranslocation/")
        if fixed { throw UpdateError("Bitte DarkPulse zuerst in den Ordner Programme ziehen und von dort öffnen.", "Please drag DarkPulse to the Applications folder first and open it from there.") }
        // Zum Ersetzen braucht es beides. Hat ein anderes Konto die App installiert, gehört sie ihm.
        if !FileManager.default.isWritableFile(atPath: folder.path) || !FileManager.default.isWritableFile(atPath: app.path) {
            throw UpdateError("Du darfst DarkPulse in \(folder.path) nicht ersetzen. Bitte jemanden mit Verwalterrechten um das Update.",
                              "You are not allowed to replace DarkPulse in \(folder.path). Please ask an administrator to install the update.")
        }
        return app
    }

    /// Lädt und prüft die neue Fassung und legt sie neben der alten bereit. Bis hierher ist nichts verändert.
    func prepare(_ version: Version, _ progress: @escaping (Double) -> Void) async throws -> URL {
        let app = try Self.place(), files = FileManager.default
        let folder = files.temporaryDirectory.appendingPathComponent("DarkPulse-Update-" + UUID().uuidString)
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: folder) }
        let name = "DarkPulse-\(version.text)-macos.dmg", address = "\(Self.files)/v\(version.text)/\(name)", image = folder.appendingPathComponent(name)

        let (text, response) = try await session.data(from: URL(string: address + ".sig")!)
        guard (response as? HTTPURLResponse)?.statusCode == 200, text.count < 200,
              let signature = Data(base64Encoded: String(decoding: text, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw UpdateError("Zu dieser Version gibt es keine Signatur.", "There is no signature for this version.")
        }
        try Task.checkCancellation()
        self.progress = progress
        try files.moveItem(at: try await fetch(URL(string: address)!, to: folder), to: image)
        guard let raw = Data(base64Encoded: Bundle.main.object(forInfoDictionaryKey: "UpdateKey") as? String ?? ""), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              key.isValidSignature(signature, for: try Data(contentsOf: image)) else {
            throw UpdateError("Die Signatur passt nicht. Die Datei wurde verworfen.", "The signature does not match. The file was discarded.")
        }

        let mount = folder.appendingPathComponent("dmg")
        try files.createDirectory(at: mount, withIntermediateDirectories: false)
        try await Self.attach(image, at: mount)
        let place: URL
        do { place = try files.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: app, create: true) } catch {
            await Self.detach(mount)
            throw error
        }
        let staged = place.appendingPathComponent("DarkPulse.app")
        do {
            try await Self.run("/usr/bin/ditto", [mount.appendingPathComponent("DarkPulse.app").path, staged.path])
        } catch {
            await Self.detach(mount)
            Self.discard(staged)
            throw error
        }
        await Self.detach(mount)
        do {
            try await check(staged, version)
        } catch {
            Self.discard(staged)
            throw error
        }
        return staged
    }

    /// Die bereitgelegte Fassung samt ihrem Ordner wieder entfernen.
    static func discard(_ staged: URL) { try? FileManager.default.removeItem(at: staged.deletingLastPathComponent()) }

    /// Echt ist die Datei schon. Hier geht es darum, ob sie die angekündigte Version ist und auf diesem Mac läuft.
    private func check(_ staged: URL, _ version: Version) async throws {
        guard let info = NSDictionary(contentsOf: staged.appendingPathComponent("Contents/Info.plist")), info["CFBundleIdentifier"] as? String == Bundle.main.bundleIdentifier,
              let found = Version(info["CFBundleShortVersionString"] as? String ?? ""), found == version, found > Self.installed else {
            throw UpdateError("Die geladene App ist nicht die erwartete Version.", "The downloaded app is not the expected version.")
        }
        let wanted = (info["LSMinimumSystemVersion"] as? String ?? "0").split(separator: ".").map { Int($0) ?? 0 } + [0, 0]
        if !ProcessInfo.processInfo.isOperatingSystemAtLeast(OperatingSystemVersion(majorVersion: wanted[0], minorVersion: wanted[1], patchVersion: 0)) {
            throw UpdateError("Diese Version braucht macOS \(wanted[0]).\(wanted[1]) oder neuer.", "This version needs macOS \(wanted[0]).\(wanted[1]) or later.")
        }
        try await Self.run("/usr/bin/codesign", ["--verify", "--deep", "--strict", staged.path])
        try await Self.run(staged.appendingPathComponent("Contents/Resources/python/bin/python3").path, ["-I", "-B", "-c", "import sqlcipher3"])
    }

    // Apple löst hdiutil durch diskutil ab. Eine installierte App soll sich auch dann noch aktualisieren können.
    private static func attach(_ image: URL, at mount: URL) async throws {
        do {
            try await run("/usr/bin/hdiutil", ["attach", "-quiet", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mount.path, image.path])
        } catch {
            try Task.checkCancellation()
            do { try await run("/usr/sbin/diskutil", ["image", "attach", "--readOnly", "--mountOptions", "nobrowse", "--mountPoint", mount.path, image.path]) } catch _ { throw error }
        }
    }

    private static func detach(_ mount: URL) async {
        // Auch nach „Abbrechen“ aushängen, deshalb als eigene Aufgabe.
        await Task.detached {
            do { try await run("/usr/bin/hdiutil", ["detach", "-quiet", "-force", mount.path]) } catch { try? await run("/usr/sbin/diskutil", ["eject", mount.path]) }
        }.value
    }

    static func run(_ program: String, _ arguments: [String]) async throws {
        try Task.checkCancellation()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = arguments
        let (status, text) = try await finish(process), name = (program as NSString).lastPathComponent
        if status != 0 { throw UpdateError("\(name) ist gescheitert. \(text)", "\(name) failed. \(text)") }
    }

    /// Startet ein Hilfsprogramm und wartet auf sein Ende. Nicht mit waitUntilExit: Das verpasst ein schnelles Ende gelegentlich und wartet dann ewig.
    static func finish(_ process: Process) async throws -> (Int32, String) {
        // Eine Datei statt einer Leitung: Die liefe bei viel Ausgabe voll, und das Hilfsprogramm bliebe stehen.
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("DarkPulse-" + UUID().uuidString)
        guard FileManager.default.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600]) else { throw UpdateError("Der Zwischenordner ist nicht beschreibbar.", "The temporary folder is not writable.") }
        defer { try? FileManager.default.removeItem(at: file) }
        let output = try FileHandle(forWritingTo: file)
        defer { try? output.close() }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = output
        let status: Int32 = try await withCheckedThrowingContinuation { done in
            process.terminationHandler = { done.resume(returning: $0.terminationStatus) }
            do { try process.run() } catch {
                process.terminationHandler = nil
                done.resume(throwing: error)
            }
        }
        let text = String(decoding: (try? Data(contentsOf: file)) ?? Data(), as: UTF8.self)
        return (status, text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Nach dem Beenden: die alte App in einem Schritt durch die neue ersetzen. Gelingt das nicht, bleibt die alte, wo sie ist.
    static func replace(with staged: URL) throws {
        // Nur die Angaben der neuen App. Die alte trägt womöglich noch die Markierung „aus dem Internet geladen“.
        _ = try FileManager.default.replaceItemAt(place(), withItemAt: staged, options: .usingNewMetadataOnly)
    }

    /// Öffnet die App wieder, sobald dieser Prozess wirklich beendet ist.
    static func reopen() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open \"$2\"", "sh", String(ProcessInfo.processInfo.processIdentifier), Bundle.main.bundlePath]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }

    // MARK: Herunterladen

    private var folder: URL?
    private func fetch(_ url: URL, to folder: URL) async throws -> URL {
        try await withCheckedThrowingContinuation { done in
            lock.lock()
            self.folder = folder
            download = done
            task = session.downloadTask(with: url)
            lock.unlock()
            task?.resume()
        }
    }

    func cancel() { task?.cancel() }

    private func finish(_ result: Result<URL, Error>) {
        lock.lock()
        let done = download
        download = nil
        lock.unlock()
        done?.resume(with: result)
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData new: Int64, totalBytesWritten written: Int64, totalBytesExpectedToWrite total: Int64) {
        if max(written, total) > Self.limit {
            finish(.failure(UpdateError("Die Datei ist unerwartet groß.", "The file is unexpectedly large.")))
            return downloadTask.cancel()
        }
        let progress = progress
        if total > 0 { DispatchQueue.main.async { progress?(Double(written) / Double(total)) } }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        // Die Datei verschwindet, sobald diese Methode endet.
        guard (downloadTask.response as? HTTPURLResponse)?.statusCode == 200, let folder else {
            return finish(.failure(UpdateError("Die Datei ließ sich nicht laden.", "The file could not be downloaded.")))
        }
        let kept = folder.appendingPathComponent("geladen")
        finish(Result { try FileManager.default.moveItem(at: location, to: kept); return kept })
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error, task is URLSessionDownloadTask { finish(.failure(error)) }
    }
}
