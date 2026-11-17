import Foundation
import CoreText
import CoreGraphics

// Export only the five wordmark glyphs as vector outlines; runtime has no font dependency.
let root = URL(fileURLWithPath: CommandLine.arguments[1])
let potato = "M26.2 3.6C33.1 5.3 37.8 12.5 36.2 19.4C35.3 23.5 32.3 26.1 30.2 30.1C27.7 35.1 24.2 39.8 18.5 40.1C11.1 40.6 4.2 35.1 3.7 28C3.3 22 6.1 17.3 10.3 13.6C15.2 9.2 18.9 1.7 26.2 3.6ZM25.6 13.6C25.2 13.1 25.3 12.3 25.9 11.9C26.5 11.4 27.3 11.4 27.7 11.9C28.2 12.4 28 13.2 27.4 13.7C26.8 14.2 26 14.1 25.6 13.6ZM13 21.2C12.5 20.8 12.4 20 12.9 19.3C13.4 18.7 14.2 18.5 14.7 18.9C15.3 19.3 15.3 20.2 14.8 20.8C14.3 21.4 13.6 21.6 13 21.2ZM21.1 30.9C20.4 30.5 20.2 29.6 20.7 28.8C21.1 28.1 22 27.9 22.7 28.3C23.4 28.7 23.6 29.6 23.1 30.4C22.7 31.1 21.8 31.4 21.1 30.9Z"
let font = CTFontCreateWithName("HelveticaNeue-Medium" as CFString, 48, nil)
let chars = Array("gamja".utf16)
var glyphs = Array(repeating: CGGlyph(), count: chars.count)
CTFontGetGlyphsForCharacters(font, chars, &glyphs, chars.count)
var advances = Array(repeating: CGSize.zero, count: chars.count)
CTFontGetAdvancesForGlyphs(font, .horizontal, glyphs, &advances, glyphs.count)
func f(_ value: CGFloat) -> String { String(format:"%.3f", Double(value)) }
var outlines = ""
var x: CGFloat = 0
for i in glyphs.indices {
    if let path = CTFontCreatePathForGlyph(font, glyphs[i], nil) {
        var d = ""
        path.applyWithBlock { pointer in
            let el = pointer.pointee
            func p(_ n:Int)->String { "\(f(el.points[n].x+x)),\(f(el.points[n].y))" }
            switch el.type {
            case .moveToPoint: d += "M\(p(0))"
            case .addLineToPoint: d += "L\(p(0))"
            case .addQuadCurveToPoint: d += "Q\(p(0)) \(p(1))"
            case .addCurveToPoint: d += "C\(p(0)) \(p(1)) \(p(2))"
            case .closeSubpath: d += "Z"
            @unknown default: break
            }
        }
        outlines += "<path d=\"\(d)\"/>"
    }
    x += advances[i].width - 1.8
}
let width = Int(ceil(54+x+4))
for (name,color) in [("mark","#171717"),("mark-inverse","#ffffff")] {
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 40 44\" role=\"img\" aria-label=\"Gamja potato mark\"><path fill=\"\(color)\" fill-rule=\"evenodd\" d=\"\(potato)\"/></svg>\n"
    try svg.write(to: root.appendingPathComponent("ui/brand/\(name).svg"), atomically:true, encoding:.utf8)
}
for (name,color) in [("logo","#171717"),("logo-inverse","#ffffff")] {
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 \(width) 56\" role=\"img\" aria-label=\"Gamja\"><path transform=\"translate(0,5) scale(1.05)\" fill=\"\(color)\" fill-rule=\"evenodd\" d=\"\(potato)\"/><g transform=\"translate(54,42) scale(1,-1)\" fill=\"\(color)\">\(outlines)</g></svg>\n"
    try svg.write(to:root.appendingPathComponent("ui/brand/\(name).svg"),atomically:true,encoding:.utf8)
}
let favicon = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 48 48\"><rect width=\"48\" height=\"48\" rx=\"12\" fill=\"#171717\"/><path transform=\"translate(4,2)\" fill=\"white\" fill-rule=\"evenodd\" d=\"\(potato)\"/></svg>\n"
try favicon.write(to:root.appendingPathComponent("ui/favicon.svg"),atomically:true,encoding:.utf8)
print("Exported potato mark, outlined wordmarks and favicon (\(width) × 56 lockup).")
