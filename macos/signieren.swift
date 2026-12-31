// Signaturen für Updates der macOS-App (Ed25519). Die App nimmt nur Dateien an, die zum öffentlichen Schlüssel in ihrer Info.plist passen.
//
//   swift macos/signieren.swift neu DATEI                 Schlüsselpaar anlegen: geheimer Teil in DATEI, öffentlicher in die Ausgabe
//   swift macos/signieren.swift DATEI.dmg                 DATEI.dmg.sig schreiben, geheimer Schlüssel in der Variablen UPDATE_SIGNING_KEY
//   swift macos/signieren.swift pruefen DATEI.dmg SCHLÜSSEL   DATEI.dmg.sig gegen den öffentlichen Schlüssel prüfen
import CryptoKit
import Foundation

func fail(_ text: String) -> Never {
    FileHandle.standardError.write(Data((text + "\n").utf8))
    exit(1)
}

let arguments = Array(CommandLine.arguments.dropFirst())
func read(_ path: String) -> Data {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else { fail("Nicht lesbar: \(path)") }
    return data
}

if arguments.count == 2, arguments[0] == "neu" {
    let key = Curve25519.Signing.PrivateKey()
    guard !FileManager.default.fileExists(atPath: arguments[1]),
          FileManager.default.createFile(atPath: arguments[1], contents: Data((key.rawRepresentation.base64EncodedString() + "\n").utf8), attributes: [.posixPermissions: 0o600])
    else { fail("Die Datei gibt es schon oder sie lässt sich nicht anlegen: \(arguments[1])") }
    print(key.publicKey.rawRepresentation.base64EncodedString())
} else if arguments.count == 1 {
    let secret = (ProcessInfo.processInfo.environment["UPDATE_SIGNING_KEY"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    guard let raw = Data(base64Encoded: secret), let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else { fail("UPDATE_SIGNING_KEY fehlt oder ist ungültig") }
    guard let signature = try? key.signature(for: read(arguments[0])),
          (try? Data((signature.base64EncodedString() + "\n").utf8).write(to: URL(fileURLWithPath: arguments[0] + ".sig"))) != nil else { fail("Signieren gescheitert") }
} else if arguments.count == 3, arguments[0] == "pruefen" {
    let text = String(decoding: read(arguments[1] + ".sig"), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let raw = Data(base64Encoded: arguments[2]), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw), let signature = Data(base64Encoded: text),
          key.isValidSignature(signature, for: read(arguments[1])) else { fail("Die Signatur passt nicht: \(arguments[1])") }
    print("Signatur in Ordnung")
} else {
    fail("Aufruf: signieren neu DATEI | signieren DATEI.dmg | signieren pruefen DATEI.dmg SCHLÜSSEL")
}
