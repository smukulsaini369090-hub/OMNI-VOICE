// Built-in Windows WinRT OcrEngine helper for OMNI-VOICE pixel-accurate screen text grounding.
using System;
using System.IO;
using System.Text;
using System.Threading;
using Windows.Foundation;
using Windows.Globalization;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;
using Windows.Storage.Streams;

public static class OmniWinOcr {
    private static T AwaitWinRt<T>(IAsyncOperation<T> op) {
        using (var ev = new ManualResetEventSlim(false)) {
            op.Completed = (info, status) => ev.Set();
            if (!ev.Wait(5000)) {
                throw new TimeoutException("Windows WinRT OCR timed out");
            }
            return op.GetResults();
        }
    }

    private static string EscapeJson(string s) {
        if (s == null) return "";
        var sb = new StringBuilder(s.Length + 8);
        foreach (char c in s) {
            if (c == '\\') sb.Append("\\\\");
            else if (c == '"') sb.Append("\\\"");
            else if (c == '\n') sb.Append("\\n");
            else if (c == '\r') sb.Append("\\r");
            else if (c == '\t') sb.Append("\\t");
            else if (c < 32) sb.AppendFormat("\\u{0:x4}", (int)c);
            else sb.Append(c);
        }
        return sb.ToString();
    }

    private static byte[] ReadAllStdin() {
        using (var input = Console.OpenStandardInput())
        using (var ms = new MemoryStream()) {
            input.CopyTo(ms);
            return ms.ToArray();
        }
    }

    [STAThread]
    public static int Main(string[] args) {
        byte[] rawBytes;
        if (args.Length >= 1 && args[0] == "--stdin") {
            rawBytes = ReadAllStdin();
        } else if (args.Length >= 1 && File.Exists(args[0])) {
            rawBytes = File.ReadAllBytes(args[0]);
        } else {
            Console.Error.WriteLine("Usage: omni_win_ocr.exe [--stdin | <image_path>]");
            return 2;
        }

        if (rawBytes.Length == 0) {
            Console.Error.WriteLine("Empty image payload");
            return 2;
        }

        OcrEngine engine = OcrEngine.TryCreateFromUserProfileLanguages();
        if (engine == null) {
            engine = OcrEngine.TryCreateFromLanguage(new Language("en-US"));
        }
        if (engine == null) {
            Console.Error.WriteLine("Windows OCR engine unavailable for installed languages");
            return 3;
        }

        using (var ras = new InMemoryRandomAccessStream()) {
            using (var writer = new DataWriter(ras.GetOutputStreamAt(0))) {
                writer.WriteBytes(rawBytes);
                AwaitWinRt(writer.StoreAsync());
                AwaitWinRt(writer.FlushAsync());
            }
            ras.Seek(0);
            BitmapDecoder decoder = AwaitWinRt(BitmapDecoder.CreateAsync(ras));
            SoftwareBitmap bmp = AwaitWinRt(
                decoder.GetSoftwareBitmapAsync(
                    BitmapPixelFormat.Bgra8,
                    BitmapAlphaMode.Premultiplied
                )
            );
            OcrResult res = AwaitWinRt(engine.RecognizeAsync(bmp));

            var sb = new StringBuilder();
            sb.Append("{\"text\":\"");
            sb.Append(EscapeJson(res.Text));
            sb.Append("\",\"lines\":[");
            bool firstLine = true;
            foreach (var line in res.Lines) {
                if (!firstLine) sb.Append(',');
                firstLine = false;
                sb.Append("{\"text\":\"");
                sb.Append(EscapeJson(line.Text));
                sb.Append("\",\"words\":[");
                bool firstWord = true;
                foreach (var word in line.Words) {
                    if (!firstWord) sb.Append(',');
                    firstWord = false;
                    var r = word.BoundingRect;
                    sb.Append("{\"text\":\"");
                    sb.Append(EscapeJson(word.Text));
                    sb.AppendFormat(
                        System.Globalization.CultureInfo.InvariantCulture,
                        "\",\"x\":{0},\"y\":{1},\"w\":{2},\"h\":{3}}}",
                        (int)Math.Round(r.X),
                        (int)Math.Round(r.Y),
                        (int)Math.Round(r.Width),
                        (int)Math.Round(r.Height)
                    );
                }
                sb.Append("]}");
            }
            sb.Append("]}");
            Console.OutputEncoding = Encoding.UTF8;
            Console.WriteLine(sb.ToString());
            return 0;
        }
    }
}
