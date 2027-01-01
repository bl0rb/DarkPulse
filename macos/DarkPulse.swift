// DarkPulse für macOS: Fenster und Menüleistensymbol für Lagebild.
//
// Die App startet den Server (start.py, dasselbe Programm wie im Container) und zeigt seine Seite in einer WebKit-Ansicht.
// Alles Fachliche steckt im Server und in der Seite. Hier geht es nur um Fenster, Menüs, Dateien und Mitteilungen.
import AppKit
import CryptoKit
import UserNotifications
import WebKit

// Wie „Auto“ in der Oberfläche: Deutsch, wenn es im System vor Englisch steht, sonst Englisch.
let german = Locale.preferredLanguages.first { $0.hasPrefix("de") || $0.hasPrefix("en") }?.hasPrefix("de") ?? false
func t(_ de: String, _ en: String) -> String { german ? de : en }

let resources = Bundle.main.resourceURL!
// Ein eigener Datenordner, etwa zum Ausprobieren, bekommt auch ein eigenes Protokoll.
let logs = ProcessInfo.processInfo.environment["LAGEBILD_DATA"].map { URL(fileURLWithPath: $0) }
    ?? FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0].appendingPathComponent("Logs/DarkPulse")
let logFile = logs.appendingPathComponent("lagebild.log")

/// Aufruf von start.py mit dem mitgelieferten Python. Nichts aus der Umgebung des Nutzers soll hineinspielen, außer LAGEBILD_… selbst.
func lagebild(_ arguments: [String]) -> Process {
    let process = Process()
    process.executableURL = resources.appendingPathComponent("python/bin/python3")
    // -E und -s: keine fremden Python-Einstellungen und Pakete. -B: Die App darf sich nicht selbst verändern, sonst bricht ihre Signatur.
    process.arguments = ["-E", "-s", "-B", "-u", resources.appendingPathComponent("start.py").path] + arguments
    var environment = ProcessInfo.processInfo.environment.filter { $0.key.hasPrefix("LAGEBILD_") || ["HOME", "USER", "TMPDIR"].contains($0.key) }
    environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    environment["LANG"] = "de_DE.UTF-8"
    environment["PYTHONUTF8"] = "1"
    process.environment = environment
    process.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
    return process
}

// MARK: - Server

/// Der laufende Server. Seine Ausgabe geht ins Protokoll, die erste Adresse darin ist die Seite.
final class Server {
    private let process = lagebild([])
    /// Die App hat keine Anmeldung. Nur wer diesen Schlüssel kennt, kommt an die Seite, und er gilt bis zum Ende dieses Servers.
    private let key = SymmetricKey(size: .bits256).withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
    private let input = Pipe(), output = Pipe()
    private var log: FileHandle?, pending = Data(), found = false
    private(set) var lastLines: [String] = []
    var ready: ((URL) -> Void)?, ended: (() -> Void)?

    func start() throws {
        try FileManager.default.createDirectory(at: logs, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let size = (try? FileManager.default.attributesOfItem(atPath: logFile.path)[.size] as? Int) ?? 0
        if size > 5_000_000 {
            let old = logs.appendingPathComponent("lagebild.alt.log")
            try? FileManager.default.removeItem(at: old)
            try? FileManager.default.moveItem(at: logFile, to: old)
        }
        if !FileManager.default.fileExists(atPath: logFile.path) {
            FileManager.default.createFile(atPath: logFile.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        log = try? FileHandle(forWritingTo: logFile)
        _ = try? log?.seekToEnd()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = output
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            DispatchQueue.main.async { self?.take(data) }
        }
        process.terminationHandler = { [weak self] _ in
            // Kurz warten, damit die letzten Zeilen mit dem Grund schon gelesen sind.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { self?.ended?() }
        }
        process.environment?["LAGEBILD_APP_SCHLUESSEL"] = key
        try process.run()
    }

    /// Adresse, die den Aufrufer hineinlässt. Sie gilt eine Minute und nur einmal, siehe app_login in app.py.
    func entrance(_ home: URL) -> URL {
        let time = String(Int(Date().timeIntervalSince1970)), salt = UUID().uuidString
        let proof = HMAC<SHA256>.authenticationCode(for: Data("\(time).\(salt)".utf8), using: SymmetricKey(data: Data(key.utf8)))
        var parts = URLComponents(url: home.appendingPathComponent("login/app"), resolvingAgainstBaseURL: false)!
        parts.queryItems = [.init(name: "zeit", value: time), .init(name: "zufall", value: salt), .init(name: "beleg", value: proof.map { String(format: "%02x", $0) }.joined())]
        return parts.url!
    }

    private func take(_ data: Data) {
        try? log?.write(contentsOf: data)
        pending.append(data)
        while let end = pending.firstIndex(of: 10) {
            let line = String(decoding: pending[pending.startIndex..<end], as: UTF8.self)
            pending.removeSubrange(pending.startIndex...end)
            // Die Zeilen je Seitenaufruf nennen nie einen Grund.
            if line.range(of: #"^\S+ - - \[.*\] ""#, options: .regularExpression) == nil { lastLines = (lastLines + [line]).suffix(3) }
            if !found, line.hasPrefix("http://127.0.0.1:"), let url = URL(string: line) {
                found = true
                ready?(url)
            }
        }
    }

    var running: Bool { process.isRunning }

    /// Beenden wie „docker stop“: erst höflich, nach fünf Sekunden hart. Gespeichertes ist immer vollständig.
    func stop(_ done: @escaping () -> Void) {
        ended = done
        guard process.isRunning else { return done() }
        try? input.fileHandleForWriting.close()
        process.terminate()
        let pid = process.processIdentifier
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [process] in
            if process.isRunning { kill(pid, SIGKILL) }
        }
    }
}

// MARK: - App

final class App: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    private var server: Server?, home: URL?
    private var window: NSWindow!, web: WKWebView!, starting: NSStackView!
    private var item: NSStatusItem!
    private var status: [String: Any] = [:]
    private var design = "", quitting = false, backingUp = false, hideAfterFullScreen = false
    private var saving: [ObjectIdentifier: (part: URL, target: URL)] = [:]
    private var activity: NSObjectProtocol?
    private let updater = Updater()
    private var update: Version?, staged: URL?, updating = false, asking = false, progressPanel: NSPanel?, installation: Task<Void, Never>?

    // MARK: Start und Ende

    func applicationDidFinishLaunching(_ note: Notification) {
        // Ohne das bremst macOS die Seite aus, sobald das Fenster zu ist, und Hinweise kämen verspätet. Der Ruhezustand bleibt erlaubt.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Lagebild")
        UNUserNotificationCenter.current().delegate = self
        NSWindow.allowsAutomaticWindowTabbing = false  // Es gibt nur ein Fenster.
        NSApp.mainMenu = mainMenu()
        makeWindow()
        if let kept = UserDefaults.standard.data(forKey: "icon") { showIcon(kept) }
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = NSImage(systemSymbolName: "waveform.path.ecg", accessibilityDescription: "DarkPulse")
        item.button?.imagePosition = .imageLeading
        item.menu = NSMenu()
        item.menu?.delegate = self
        startServer()
        showWindow()
        // Kurz nach dem Start und dann alle sechs Stunden. Der Zeitgeber läuft auch nach dem Ruhezustand weiter.
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { self.lookForUpdate() }
        Timer.scheduledTimer(withTimeInterval: 6 * 3600, repeats: true) { [weak self] _ in self?.lookForUpdate() }
    }

    private func startServer() {
        let server = Server()
        self.server = server
        status = [:]
        showStatus()
        starting.isHidden = false
        web.isHidden = true
        server.ready = { [weak self] url in
            // „localhost“ wie bisher, denn das Fenster merkt sich Einstellungen je Adresse.
            guard let self, let port = url.port, let url = URL(string: "http://localhost:\(port)") else { return }
            home = url
            enter()
        }
        server.ended = { [weak self] in self?.serverEnded() }
        do { try server.start() } catch { serverEnded(error.localizedDescription) }
    }

    private func serverEnded(_ reason: String? = nil) {
        home = nil
        status = [:]
        showStatus()
        guard !quitting else { return }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = t("Lagebild wurde unerwartet beendet", "Lagebild ended unexpectedly")
        alert.informativeText = reason ?? server?.lastLines.joined(separator: "\n") ?? ""
        alert.addButton(withTitle: t("Neu starten", "Restart"))
        alert.addButton(withTitle: t("Protokoll zeigen", "Show log"))
        alert.addButton(withTitle: t("Beenden", "Quit"))
        NSApp.activate(ignoringOtherApps: true)
        while true {
            switch alert.runModal() {
            case .alertFirstButtonReturn: return startServer()
            case .alertSecondButtonReturn: showLog()
            default: return NSApp.perform(#selector(NSApplication.terminate(_:)), with: nil, afterDelay: 0)  // Warum nicht direkt, steht bei quitForUpdate.
            }
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard !quitting else { return .terminateNow }
        guard let server, server.running else {
            if staged == nil { return .terminateNow }
            quitting = true
            DispatchQueue.main.async { self.finishQuitting(sender) }
            return .terminateLater
        }
        unsaved { [weak self] open in
            guard let self else { return }
            if open || backingUp {
                showWindow()
                let alert = NSAlert()
                alert.messageText = backingUp ? t("Die Sicherung läuft noch", "The backup is still running") : t("Es gibt ungespeicherte Änderungen", "There are unsaved changes")
                alert.informativeText = t("Beim Beenden geht das verloren.", "This will be lost when you quit.")
                alert.addButton(withTitle: t("Zurück", "Go back"))
                alert.addButton(withTitle: t("Trotzdem beenden", "Quit anyway"))
                if alert.runModal() == .alertFirstButtonReturn {
                    if let staged { Updater.discard(staged) }
                    staged = nil
                    return sender.reply(toApplicationShouldTerminate: false)
                }
            }
            quitting = true
            server.stop { self.finishQuitting(sender) }
        }
        return .terminateLater
    }

    /// Der Server ist beendet, die Datenbank also in Ruhe. Liegt ein Update bereit, kommt es jetzt an seinen Platz.
    private func finishQuitting(_ sender: NSApplication) {
        guard let staged else { return sender.reply(toApplicationShouldTerminate: true) }
        self.staged = nil
        do {
            try Updater.replace(with: staged)
            try? Updater.reopen()
            sender.reply(toApplicationShouldTerminate: true)
        } catch {
            Updater.discard(staged)
            quitting = false
            sender.reply(toApplicationShouldTerminate: false)
            startServer()
            tell(t("Das Update ließ sich nicht einsetzen", "The update could not be installed"), error.localizedDescription)
        }
    }

    /// Fragt die Seite wie ein Browser vor dem Schließen. Sie speichert Dashboards dabei selbst, deshalb nach einer Sekunde noch einmal.
    private func unsaved(_ answer: @escaping (Bool) -> Void) {
        var open = true
        let once: (Bool) -> Void = { value in if open { open = false; answer(value) } }
        let ask = "(()=>{const e=new Event('beforeunload',{cancelable:true});dispatchEvent(e);return e.defaultPrevented})()"
        guard home != nil, isHome(web.url) else { return once(false) }
        web.evaluateJavaScript(ask) { [weak self] value, _ in
            guard value as? Bool == true, let self else { return once(false) }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                self.web.evaluateJavaScript(ask) { value, _ in once(value as? Bool == true) }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 4) { once(false) }  // Eine hängende Seite hält das Beenden nicht auf.
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool { true }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool { showWindow(); return true }

    // MARK: Fenster

    private func makeWindow() {
        let settings = WKWebViewConfiguration()
        settings.preferences.isElementFullscreenEnabled = true
        if #available(macOS 14.0, *) { settings.preferences.inactiveSchedulingPolicy = .none }
        let bridge = Bridge(self)
        settings.userContentController.add(bridge, name: "lagebild")
        settings.userContentController.addScriptMessageHandler(bridge, contentWorld: .page, name: "mitteilung")
        settings.userContentController.addUserScript(WKUserScript(source: Bridge.script, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        web = WKWebView(frame: .zero, configuration: settings)
        web.navigationDelegate = self
        web.uiDelegate = self
        web.allowsBackForwardNavigationGestures = true
        web.pageZoom = UserDefaults.standard.object(forKey: "zoom") as? Double ?? 1

        let spinner = NSProgressIndicator()
        spinner.style = .spinning
        spinner.startAnimation(nil)
        starting = NSStackView(views: [spinner, NSTextField(labelWithString: t("Lagebild startet …", "Lagebild is starting …"))])
        starting.orientation = .vertical
        starting.spacing = 14

        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1320, height: 860), styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "DarkPulse"
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.contentMinSize = NSSize(width: 380, height: 480)
        window.collectionBehavior = .fullScreenPrimary
        dress(light: UserDefaults.standard.bool(forKey: "hell"), system: UserDefaults.standard.bool(forKey: "system"))  // Wie zuletzt, bis sich die Seite meldet.
        let content = window.contentView!
        for view in [web!, starting!] {
            view.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(view)
        }
        NSLayoutConstraint.activate([
            web.leadingAnchor.constraint(equalTo: content.leadingAnchor), web.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            web.topAnchor.constraint(equalTo: content.topAnchor), web.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            starting.centerXAnchor.constraint(equalTo: content.centerXAnchor), starting.centerYAnchor.constraint(equalTo: content.centerYAnchor),
        ])
        window.center()
        window.setFrameAutosaveName("Lagebild")
    }

    @objc func showWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Schließen versteckt nur. Abruf, Hinweise und Menüleiste laufen weiter.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        // Im Vollbild bliebe sonst ein leerer schwarzer Schreibtisch zurück.
        if sender.styleMask.contains(.fullScreen) {
            hideAfterFullScreen = true
            sender.toggleFullScreen(nil)
        } else {
            sender.orderOut(nil)
        }
        return false
    }

    func windowDidExitFullScreen(_ note: Notification) {
        if hideAfterFullScreen { window.orderOut(nil) }
        hideAfterFullScreen = false
    }

    func isHome(_ url: URL?) -> Bool {
        guard let url, let home else { return false }
        return url.scheme == "http" && url.port == home.port && ["127.0.0.1", "localhost"].contains(url.host ?? "")
    }

    /// Eine Seite öffnen, ohne sie neu zu laden.
    func go(_ page: String) {
        showWindow()
        if isHome(web.url) { web.evaluateJavaScript("location.hash='#\(page)'") }
    }

    // MARK: Menüs

    private func entry(_ title: String, _ action: Selector?, _ key: String = "", _ modifiers: NSEvent.ModifierFlags = .command) -> NSMenuItem {
        let entry = NSMenuItem(title: title, action: action, keyEquivalent: key)
        entry.keyEquivalentModifierMask = modifiers
        return entry
    }

    private func menu(_ title: String, _ entries: [NSMenuItem]) -> NSMenuItem {
        let head = NSMenuItem(), menu = NSMenu(title: title)
        entries.forEach(menu.addItem)
        head.submenu = menu
        return head
    }

    private func mainMenu() -> NSMenu {
        let bar = NSMenu()
        bar.addItem(menu("DarkPulse", [
            entry(t("Über DarkPulse", "About DarkPulse"), #selector(NSApplication.orderFrontStandardAboutPanel(_:))),
            entry(t("Nach Updates suchen …", "Check for Updates …"), #selector(askForUpdate)),
            entry(t("Automatisch nach Updates suchen", "Check for Updates Automatically"), #selector(toggleUpdates)),
            entry(t("Mitteilungen einrichten …", "Set Up Notifications …"), #selector(openNotes)), .separator(),
            entry(t("DarkPulse ausblenden", "Hide DarkPulse"), #selector(NSApplication.hide(_:)), "h"),
            entry(t("Andere ausblenden", "Hide Others"), #selector(NSApplication.hideOtherApplications(_:)), "h", [.command, .option]),
            entry(t("Alle einblenden", "Show All"), #selector(NSApplication.unhideAllApplications(_:))), .separator(),
            entry(t("DarkPulse beenden", "Quit DarkPulse"), #selector(NSApplication.terminate(_:)), "q"),
        ]))
        bar.addItem(menu(t("Ablage", "File"), [
            entry(t("Alle Quellen aktualisieren", "Update All Sources"), #selector(refresh), "r", [.command, .shift]),
            entry(t("Im Browser öffnen", "Open in Browser"), #selector(openInBrowser)), .separator(),
            entry(t("Daten sichern …", "Back Up Data …"), #selector(backUp)),
            entry(t("Schlüssel im Finder zeigen", "Show Key in Finder"), #selector(showKey)),
            entry(t("Datenordner zeigen", "Show Data Folder"), #selector(showData)),
            entry(t("Protokoll zeigen", "Show Log"), #selector(showLog)), .separator(),
            entry(t("Fenster schließen", "Close Window"), #selector(NSWindow.performClose(_:)), "w"),
        ]))
        bar.addItem(menu(t("Bearbeiten", "Edit"), [
            entry(t("Widerrufen", "Undo"), Selector(("undo:")), "z"), entry(t("Wiederholen", "Redo"), Selector(("redo:")), "z", [.command, .shift]), .separator(),
            entry(t("Ausschneiden", "Cut"), #selector(NSText.cut(_:)), "x"), entry(t("Kopieren", "Copy"), #selector(NSText.copy(_:)), "c"),
            entry(t("Einsetzen", "Paste"), #selector(NSText.paste(_:)), "v"), entry(t("Alles auswählen", "Select All"), #selector(NSText.selectAll(_:)), "a"),
        ]))
        bar.addItem(menu(t("Darstellung", "View"), [
            entry(t("Seite neu laden", "Reload Page"), #selector(reloadPage), "r"), .separator(),
            entry(t("Größer", "Zoom In"), #selector(larger), "+"), entry(t("Kleiner", "Zoom Out"), #selector(smaller), "-"),
            entry(t("Originalgröße", "Actual Size"), #selector(actualSize), "0"), .separator(),
            entry(t("Vollbild", "Full Screen"), #selector(NSWindow.toggleFullScreen(_:)), "f", [.command, .control]),
        ]))
        let windows = menu(t("Fenster", "Window"), [
            entry(t("Im Dock ablegen", "Minimize"), #selector(NSWindow.performMiniaturize(_:)), "m"), entry(t("Zoomen", "Zoom"), #selector(NSWindow.performZoom(_:))), .separator(),
            entry("Lagebild", #selector(showWindow), "1"),
        ])
        bar.addItem(windows)
        NSApp.windowsMenu = windows.submenu
        return bar
    }

    /// Das Menü in der Menüleiste. Die Werte meldet die angemeldete Seite, siehe tellApp in app.js.
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func line(_ text: String) { menu.addItem(entry(text, nil)) }
        if home == nil || status["signedIn"] as? Bool != true {
            line(t("Lagebild startet …", "Lagebild is starting …"))
        } else {
            for name in ["own", "world"] { if let text = status[name] as? String, !text.isEmpty { menu.addItem(entry(text, #selector(openOverview))) } }
            if let text = status["state"] as? String, !text.isEmpty { line(text) }
            menu.addItem(.separator())
            menu.addItem(entry(status["alerts"] as? String ?? t("Hinweise", "Alerts"), #selector(openAlerts)))
        }
        if let update { menu.addItem(entry(t("Version \(update.text) installieren …", "Install Version \(update.text) …"), #selector(askForUpdate))) }
        menu.addItem(.separator())
        menu.addItem(entry(t("Lagebild öffnen", "Open Lagebild"), #selector(showWindow)))
        menu.addItem(entry(t("Alle Quellen aktualisieren", "Update All Sources"), #selector(refresh)))
        menu.addItem(entry(t("Im Browser öffnen", "Open in Browser"), #selector(openInBrowser)))
        menu.addItem(.separator())
        menu.addItem(entry(t("DarkPulse beenden", "Quit DarkPulse"), #selector(NSApplication.terminate(_:))))
    }

    /// Titelleiste und Hintergrund passen zum gewählten Design. Nur „Paper“ ist hell. Beim Design „System“ bleibt das Fenster ohne eigene Vorgabe,
    /// denn die Seite liest daraus, ob macOS gerade hell oder dunkel ist.
    private func dress(light: Bool, system: Bool) {
        window.appearance = system ? nil : NSAppearance(named: light ? .aqua : .darkAqua)
        web.underPageBackgroundColor = light ? NSColor(red: 0.957, green: 0.961, blue: 0.969, alpha: 1) : NSColor(red: 0.067, green: 0.075, blue: 0.082, alpha: 1)
    }

    func take(_ status: [String: Any]) {
        self.status = status
        if let wanted = status["design"] as? String, wanted != design { dressIcon(wanted) }
        if let light = status["hell"] as? Bool {
            let system = status["system"] as? Bool == true, kept = UserDefaults.standard
            if light != kept.bool(forKey: "hell") || system != kept.bool(forKey: "system") {
                kept.set(light, forKey: "hell")
                kept.set(system, forKey: "system")
                dress(light: light, system: system)
            }
        }
        showStatus()
    }

    /// Das Symbol im Dock nimmt die Farben des gewählten Designs an. Der Server färbt es, damit Seite und App dasselbe zeigen.
    /// Im Finder bleibt das Symbol aus der App, denn die darf sich nicht selbst verändern.
    private func dressIcon(_ wanted: String) {
        guard let home, var parts = URLComponents(url: home.appendingPathComponent("icons/darkpulse.svg"), resolvingAgainstBaseURL: false) else { return }
        design = wanted
        parts.queryItems = [.init(name: "design", value: wanted)]
        URLSession.shared.dataTask(with: parts.url!) { [weak self] data, answer, _ in
            guard let data, (answer as? HTTPURLResponse)?.statusCode == 200 else { return }
            DispatchQueue.main.async {
                guard let self, self.design == wanted, self.showIcon(data) else { return }
                UserDefaults.standard.set(data, forKey: "icon")  // Beim nächsten Start gleich das richtige
            }
        }.resume()
    }

    @discardableResult private func showIcon(_ data: Data) -> Bool {
        guard let shape = NSImage(data: data), shape.isValid else { return false }
        // Ränder wie bei allen Symbolen von macOS: 824 von 1024 Punkten
        NSApp.applicationIconImage = NSImage(size: NSSize(width: 1024, height: 1024), flipped: false) { _ in
            shape.draw(in: NSRect(x: 100, y: 100, width: 824, height: 824))
            return true
        }
        return true
    }

    private func showStatus() {
        let open = status["open"] as? Int ?? 0
        item?.button?.title = open > 0 ? " \(min(open, 99))\(open > 99 ? "+" : "")" : ""
        item?.button?.toolTip = "DarkPulse" + (open > 0 ? " · " + (status["alerts"] as? String ?? "") : "")
        NSApp.dockTile.badgeLabel = open > 0 ? String(open) : nil
    }

    @objc func validateMenuItem(_ entry: NSMenuItem) -> Bool {
        switch entry.action {
        case #selector(refresh): return status["signedIn"] as? Bool == true && status["busy"] as? Bool != true
        case #selector(askForUpdate): return !updating && !asking
        case #selector(toggleUpdates): entry.state = updatesOn ? .on : .off; return true
        case #selector(openInBrowser), #selector(reloadPage): return home != nil
        case #selector(backUp): return home != nil && !updating && !backingUp
        default: return true
        }
    }

    @objc func openAlerts() { go("hinweise") }
    @objc func openNotes() { go("einstellungen/mitteilungen") }
    @objc func openOverview() { go("uebersicht") }
    @objc func refresh() { web.evaluateJavaScript("document.getElementById('refresh')?.click()") }
    @objc func openInBrowser() { if let home, let server { NSWorkspace.shared.open(server.entrance(home)) } }
    private func enter() { if let home, let server { web.load(URLRequest(url: server.entrance(home))) } }
    /// Nicht „reload“: So heißt schon eine Methode der WebKit-Ansicht, und die käme im Menü zuerst an die Reihe.
    @objc func reloadPage() { if isHome(web.url) { web.reload() } else { enter() } }
    @objc func larger() { zoom(min(web.pageZoom + 0.1, 3)) }
    @objc func smaller() { zoom(max(web.pageZoom - 0.1, 0.5)) }
    @objc func actualSize() { zoom(1) }
    private func zoom(_ value: Double) {
        web.pageZoom = value
        UserDefaults.standard.set(value, forKey: "zoom")
    }

    // MARK: Daten

    private func path(_ variable: String, _ standard: String) -> URL {
        URL(fileURLWithPath: ProcessInfo.processInfo.environment[variable] ?? NSHomeDirectory() + "/" + standard)
    }

    @objc func showKey() { NSWorkspace.shared.activateFileViewerSelecting([path("LAGEBILD_KEY_FILE", ".lagebild/datenbank.key")]) }
    @objc func showData() { NSWorkspace.shared.open(path("LAGEBILD_DATA", "Library/Application Support/DarkPulse")) }
    @objc func showLog() { NSWorkspace.shared.open(logFile) }

    @objc func backUp() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "lagebild-" + ISO8601DateFormatter.string(from: Date(), timeZone: .current, formatOptions: [.withFullDate]) + ".sqlite"
        panel.message = t("Die Sicherung ist verschlüsselt. Lesbar ist sie nur mit dem Schlüssel, der nicht enthalten ist.",
                          "The backup is encrypted. It can only be read with the key, which is not included.")
        showWindow()
        panel.beginSheetModal(for: window) { [weak self] answer in
            guard answer == .OK, let target = panel.url, let self else { return }
            guard let part = draft(for: target) else { return }
            backingUp = true
            run(["sicherung", part.path]) { ok, text in
                self.backingUp = false
                do {
                    if ok { try self.move(part, to: target) }
                    self.tell(ok ? t("Gesichert und geprüft", "Backed up and verified") : t("Die Sicherung ist gescheitert", "The backup failed"),
                              ok ? t("Ohne den Schlüssel ist die Sicherung nicht lesbar. Bitte einmal getrennt sichern: Ablage → Schlüssel im Finder zeigen.",
                                     "Without the key the backup cannot be read. Please store it separately once: File → Show Key in Finder.") : text)
                } catch {
                    self.tell(t("Die Sicherung ist gescheitert", "The backup failed"), error.localizedDescription)
                }
            }
        }
    }

    private func run(_ arguments: [String], _ done: @escaping (Bool, String) -> Void) {
        Task { @MainActor in
            do {
                let (status, text) = try await Updater.finish(lagebild(arguments))
                done(status == 0, text)
            } catch { done(false, error.localizedDescription) }
        }
    }

    /// Platz für eine halbfertige Datei, auf demselben Laufwerk wie das Ziel. „Ersetzen“ hat die Person im Dialog schon bestätigt,
    /// die alte Datei verschwindet aber erst, wenn die neue fertig ist. Den Ordner räumt macOS auf.
    func draft(for target: URL) -> URL? {
        do {
            return try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: target, create: true).appendingPathComponent("lagebild")
        } catch {
            tell(t("Dort lässt sich nichts speichern", "Nothing can be saved there"), error.localizedDescription)
            return nil
        }
    }

    func move(_ part: URL, to target: URL) throws {
        if FileManager.default.fileExists(atPath: target.path) {
            _ = try FileManager.default.replaceItemAt(target, withItemAt: part)
        } else {
            try FileManager.default.moveItem(at: part, to: target)
        }
    }

    func tell(_ title: String, _ text: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.beginSheetModal(for: window)
    }
}

// MARK: - Seite und Verweise

extension App: WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
    func webView(_ web: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        if action.shouldPerformDownload { return decisionHandler(isHome(web.url) ? .download : .cancel) }
        if isHome(url) || url.absoluteString == "about:blank" { return decisionHandler(.allow) }
        outside(url)
        decisionHandler(.cancel)
    }

    /// Fremde Seiten gehören in den Browser, Mailadressen ins Mailprogramm. Andere Adressarten öffnet die App nicht.
    private func outside(_ url: URL) {
        if ["https", "http", "mailto"].contains(url.scheme ?? "") { NSWorkspace.shared.open(url) }
    }

    func webView(_ web: WKWebView, decidePolicyFor response: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        // Der Zugang fehlt, etwa weil jemand die Cookies gelöscht hat. Die App holt sich dann einfach einen neuen.
        if response.isForMainFrame, isHome(response.response.url), (response.response as? HTTPURLResponse)?.statusCode == 401 {
            decisionHandler(.cancel)
            return enter()
        }
        let kind = (response.response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Disposition") ?? ""
        decisionHandler(isHome(response.response.url) && kind.hasPrefix("attachment") ? .download : .allow)
    }

    func webView(_ web: WKWebView, didFinish navigation: WKNavigation!) {
        starting.isHidden = true
        web.isHidden = false
        if !isHome(web.url) { take([:]) }
    }

    func webView(_ web: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        // Ein abgebrochener Aufruf ist kein Fehler, etwa wenn aus einer Seite ein Download wird.
        let error = error as NSError
        guard !(error.domain == NSURLErrorDomain && error.code == NSURLErrorCancelled), !(error.domain == "WebKitErrorDomain" && error.code == 102), server?.running == true else { return }
        tell(t("Die Seite ließ sich nicht laden", "The page could not be loaded"), error.localizedDescription)
    }

    func webViewWebContentProcessDidTerminate(_ web: WKWebView) { reloadPage() }

    func webView(_ web: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = action.request.url, isHome(web.url) { isHome(url) ? { _ = web.load(action.request) }() : outside(url) }
        return nil
    }

    func webView(_ web: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(_ web: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: t("Abbrechen", "Cancel"))
        alert.beginSheetModal(for: window) { completionHandler($0 == .alertFirstButtonReturn) }
    }

    func webView(_ web: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { completionHandler($0 == .OK ? panel.urls : nil) }
    }

    // Berichte, Tabellen und Dashboards speichern

    func webView(_ web: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) { download.delegate = self }
    func webView(_ web: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) { download.delegate = self }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.beginSheetModal(for: window) { [weak self] answer in
            guard answer == .OK, let target = panel.url, let self else { return completionHandler(nil) }
            // WebKit überschreibt nichts, deshalb der Umweg.
            guard let part = draft(for: target) else { return completionHandler(nil) }
            saving[ObjectIdentifier(download)] = (part, target)
            completionHandler(part)
        }
    }

    func downloadDidFinish(_ download: WKDownload) {
        guard let file = saving.removeValue(forKey: ObjectIdentifier(download)) else { return }
        do { try move(file.part, to: file.target) } catch {
            tell(t("Die Datei ließ sich nicht speichern", "The file could not be saved"), error.localizedDescription)
        }
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        guard let file = saving.removeValue(forKey: ObjectIdentifier(download)) else { return }  // Abgebrochen, bevor ein Ort gewählt war.
        try? FileManager.default.removeItem(at: file.part)
        tell(t("Die Datei ließ sich nicht speichern", "The file could not be saved"), error.localizedDescription)
    }
}

// MARK: - Updates

extension App {
    var updatesOn: Bool { UserDefaults.standard.object(forKey: "updates") as? Bool ?? true }

    @objc func toggleUpdates() {
        UserDefaults.standard.set(!updatesOn, forKey: "updates")
        if updatesOn { lookForUpdate() } else { update = nil }
    }

    /// Still im Hintergrund. Eine neue Version steht dann im Menü und meldet sich einmal. Installiert wird nie von selbst.
    func lookForUpdate() {
        guard updatesOn, !updating else { return }
        Task { @MainActor in
            guard let found = try? await updater.latest() else { return }
            update = found
            guard UserDefaults.standard.string(forKey: "gemeldeteVersion") != found.text else { return }
            UserDefaults.standard.set(found.text, forKey: "gemeldeteVersion")
            notify(["title": t("DarkPulse \(found.text) ist da", "DarkPulse \(found.text) is available"), "body": t("Zum Installieren anklicken.", "Click to install."), "tag": "update"])
        }
    }

    @objc func askForUpdate() {
        // Schon während der Frage gesperrt, sonst stünden nach zwei Klicks zwei Angebote hintereinander.
        guard !updating, !asking else { return }
        asking = true
        showWindow()
        Task { @MainActor in
            do {
                guard let found = try await updater.latest() else {
                    asking = false
                    update = nil
                    return tell(t("DarkPulse ist aktuell", "DarkPulse is up to date"), "Version \(Updater.installed.text)")
                }
                update = found
                offer(found)
            } catch {
                asking = false
                tell(t("Die Suche nach Updates ist gescheitert", "Checking for updates failed"), error.localizedDescription)
            }
        }
    }

    private func offer(_ version: Version) {
        let alert = NSAlert()
        alert.messageText = t("DarkPulse \(version.text) ist da", "DarkPulse \(version.text) is available")
        alert.informativeText = t("Installiert ist \(Updater.installed.text). DarkPulse sichert zuerst die Datenbank, ersetzt dann die App und startet neu. Deine Daten bleiben erhalten.",
                                  "Version \(Updater.installed.text) is installed. DarkPulse backs up the database first, then replaces the app and restarts. Your data is kept.")
        alert.addButton(withTitle: t("Installieren und neu starten", "Install and Restart"))
        alert.addButton(withTitle: t("Später", "Later"))
        alert.addButton(withTitle: t("Was ist neu?", "What Is New?"))
        alert.beginSheetModal(for: window) { [weak self] answer in
            self?.asking = false
            if answer == .alertFirstButtonReturn { self?.install(version) }
            if answer == .alertThirdButtonReturn { NSWorkspace.shared.open(Updater.notes(version)) }
        }
    }

    private func install(_ version: Version) {
        guard !updating, !backingUp else { return }
        updating = true
        let bar = showProgress(version)
        installation = Task { @MainActor in
            var ready: URL?
            do {
                let new = try await updater.prepare(version) { part in
                    bar.isIndeterminate = part >= 1  // Danach folgt die Prüfung, ohne messbaren Fortschritt.
                    bar.doubleValue = part
                    if part >= 1 { bar.startAnimation(nil) }
                }
                ready = new
                try await saveBefore(version)
                try Task.checkCancellation()
                hideProgress()
                updating = false
                if quitting { return Updater.discard(new) }  // Jemand hat inzwischen beendet, das geht vor.
                staged = new
                quitForUpdate()
            } catch {
                hideProgress()
                updating = false
                if let ready { Updater.discard(ready) }
                if error is CancellationError || (error as? URLError)?.code == .cancelled { return }
                tell(t("Das Update ist gescheitert", "The update failed"), error.localizedDescription + "\n\n" + t("Es wurde nichts verändert.", "Nothing was changed."))
            }
        }
    }

    /// macOS überhört „terminate“, solange ein Blatt am Fenster hängt, auch während es noch wegklappt. Deshalb warten, bis keines mehr da ist.
    /// „perform“ statt der Hauptwarteschlange, weil „terminate“ auf Antworten wartet, die über genau diese kommen.
    @objc private func quitForUpdate() {
        if window.attachedSheet == nil { NSApp.perform(#selector(NSApplication.terminate(_:)), with: nil, afterDelay: 0) } else { perform(#selector(quitForUpdate), with: nil, afterDelay: 0.1) }
    }

    /// Eine neue Fassung kann die Datenbank umbauen. Die letzten drei Sicherungen dieser Art bleiben liegen.
    private func saveBefore(_ version: Version) async throws {
        let folder = path("LAGEBILD_DATA", "Library/Application Support/DarkPulse").appendingPathComponent("Sicherungen"), files = FileManager.default
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let stamp = DateFormatter()
        stamp.locale = Locale(identifier: "en_US_POSIX")
        stamp.dateFormat = "yyyy-MM-dd-HHmmss"
        let target = folder.appendingPathComponent("vor-update-\(stamp.string(from: Date())).sqlite")
        let (ok, text) = await withCheckedContinuation { done in run(["sicherung", target.path]) { done.resume(returning: ($0, $1)) } }
        if !ok { throw UpdateError("Die Datenbank ließ sich vorher nicht sichern. \(text)", "The database could not be backed up first. \(text)") }
        let old = try files.contentsOfDirectory(atPath: folder.path).filter { $0.hasPrefix("vor-update-") && $0.hasSuffix(".sqlite") }.sorted().dropLast(3)
        for name in old { try? files.removeItem(at: folder.appendingPathComponent(name)) }
    }

    private func showProgress(_ version: Version) -> NSProgressIndicator {
        let bar = NSProgressIndicator(), label = NSTextField(labelWithString: t("DarkPulse \(version.text) wird geladen und geprüft …", "Downloading and verifying DarkPulse \(version.text) …"))
        bar.isIndeterminate = false
        bar.maxValue = 1
        bar.widthAnchor.constraint(equalToConstant: 320).isActive = true
        let cancel = NSButton(title: t("Abbrechen", "Cancel"), target: self, action: #selector(cancelUpdate))
        let stack = NSStackView(views: [label, bar, cancel])
        stack.orientation = .vertical
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 24, bottom: 20, right: 24)
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 370, height: 120), styleMask: [.titled], backing: .buffered, defer: true)
        panel.contentView = stack
        panel.preventsApplicationTerminationWhenModal = false  // Sonst ließe sich der Mac währenddessen nicht abmelden.
        window.beginSheet(panel)
        progressPanel = panel
        return bar
    }

    private func hideProgress() {
        if let panel = progressPanel { window.endSheet(panel) }
        progressPanel = nil
    }

    @objc private func cancelUpdate() {
        installation?.cancel()
        updater.cancel()
    }
}

// MARK: - Mitteilungen

extension App: UNUserNotificationCenterDelegate {
    /// Hinweise eigener Regeln als Mitteilung von macOS. WebKit kennt die Schnittstelle der Browser dafür nicht.
    func notify(_ data: [String: Any]) {
        let content = UNMutableNotificationContent()
        content.title = String((data["title"] as? String ?? "Lagebild").prefix(200))
        content.body = String((data["body"] as? String ?? "").prefix(500))
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: data["tag"] as? String ?? UUID().uuidString, content: content, trigger: nil))
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .list])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler done: @escaping () -> Void) {
        let tag = response.notification.request.identifier
        DispatchQueue.main.async {
            self.showWindow()
            if tag == "update" { self.askForUpdate(); return done() }
            // Die Seite weiß, was zu dieser Mitteilung gehört. Als Argument übergeben, damit Text aus dem Netz nie als Programm läuft.
            if self.isHome(self.web.url) { self.web.callAsyncJavaScript("Notification.clicked?.(tag)", arguments: ["tag": tag], in: nil, in: .page) }
            done()
        }
    }
}

/// Nimmt Nachrichten der Seite an, aber nur von Lagebild selbst.
final class Bridge: NSObject, WKScriptMessageHandler, WKScriptMessageHandlerWithReply {
    private weak var app: App?
    init(_ app: App) { self.app = app }

    static let script = """
    (() => {
      const send = data => webkit.messageHandlers.mitteilung.postMessage(data)
      const shown = new Map()
      class Notification {
        static permission = 'granted'  // Eingeschaltet wird erst nach requestPermission, danach entscheidet macOS.
        static requestPermission() { return send({frage: true}) }
        static clicked(tag) {
          const note = shown.get(tag)
          // Nach einem Neuladen kennt die Seite ältere Mitteilungen nicht mehr.
          if (note) note.onclick?.(); else location.hash = /^lagebild\\d*$/.test(tag) ? '#hinweise' : '#uebersicht'
        }
        constructor(title, {body = '', tag = String(Math.random())} = {}) {
          shown.delete(tag)
          shown.set(tag, this)
          if (shown.size > 50) shown.delete(shown.keys().next().value)
          send({title: String(title), body: String(body), tag})
        }
        close() {}
      }
      Object.defineProperty(window, 'Notification', {value: Notification, configurable: true, writable: true})
    })()
    """

    private func trusted(_ message: WKScriptMessage) -> Bool {
        let origin = message.frameInfo.securityOrigin
        return message.frameInfo.isMainFrame && app?.isHome(URL(string: "\(origin.protocol)://\(origin.host):\(origin.port)")) == true
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        if trusted(message), let data = message.body as? [String: Any] { app?.take(data) }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage, replyHandler: @escaping (Any?, String?) -> Void) {
        guard trusted(message), let data = message.body as? [String: Any] else { return replyHandler("denied", nil) }
        guard data["frage"] != nil else {
            app?.notify(data)
            return replyHandler("granted", nil)
        }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, error in
            if let error { NSLog("Mitteilungen: %@", error.localizedDescription) }
            DispatchQueue.main.async { replyHandler(granted ? "granted" : "denied", nil) }
        }
    }
}

let app = App()
NSApplication.shared.delegate = app
NSApplication.shared.setActivationPolicy(.regular)
NSApplication.shared.run()
