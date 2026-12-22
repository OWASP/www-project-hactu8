// Render a dark 1920x1080 title card PNG: swift title_card.swift "Text" out.png
// Used by build_video.py because Homebrew's ffmpeg has no drawtext filter.
import AppKit

let args = CommandLine.arguments
guard args.count == 3 else {
    FileHandle.standardError.write("usage: title_card.swift TEXT OUT.png\n".data(using: .utf8)!)
    exit(2)
}
let text = args[1], out = args[2]
let w = 1920, h = 1080
guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h,
                                 bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                 colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { exit(1) }
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
NSColor(red: 0x0d / 255.0, green: 0x11 / 255.0, blue: 0x17 / 255.0, alpha: 1).setFill()
NSRect(x: 0, y: 0, width: w, height: h).fill()
let style = NSMutableParagraphStyle()
style.alignment = .center
let attrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 72, weight: .semibold),
    .foregroundColor: NSColor(red: 0xe6 / 255.0, green: 0xed / 255.0, blue: 0xf3 / 255.0, alpha: 1),
    .paragraphStyle: style,
]
let s = NSAttributedString(string: text, attributes: attrs)
let box = NSRect(x: 160, y: 0, width: w - 320, height: h)
let size = s.boundingRect(with: box.size, options: [.usesLineFragmentOrigin]).size
s.draw(with: NSRect(x: 160, y: (CGFloat(h) - size.height) / 2, width: box.width, height: size.height),
       options: [.usesLineFragmentOrigin])
NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
