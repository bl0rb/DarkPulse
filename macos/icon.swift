// Erzeugt macos/DarkPulse.icns aus icons/darkpulse.svg: swift macos/icon.swift
// Nur nach einer Änderung am Icon nötig. Ränder wie bei allen Symbolen von macOS: 824 von 1024 Punkten.
import AppKit

let shape = NSImage(contentsOfFile: "icons/darkpulse.svg")!
let folder = FileManager.default.temporaryDirectory.appendingPathComponent("DarkPulse-\(UUID().uuidString).iconset")
try! FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let size = points * scale, side = Double(size)
        let map = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: map)
        NSGraphicsContext.current!.imageInterpolation = .high
        shape.draw(in: NSRect(x: side * 100 / 1024, y: side * 100 / 1024, width: side * 824 / 1024, height: side * 824 / 1024))
        try! map.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent("icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"))
    }
}
let tool = try! Process.run(URL(fileURLWithPath: "/usr/bin/iconutil"), arguments: ["-c", "icns", folder.path, "-o", "macos/DarkPulse.icns"])
tool.waitUntilExit()
exit(tool.terminationStatus)
