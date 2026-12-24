import UIKit
import WebKit

/// 데모용 WebView 화면. JavaScript 활성과 http 로드, 검증 없는 브리지를 포함한다 (정적 점검 픽스처).
final class WebViewController: UIViewController, WKScriptMessageHandler {
    private var webView: WKWebView!

    override func viewDidLoad() {
        super.viewDidLoad()
        let configuration = WKWebViewConfiguration()
        configuration.preferences.javaScriptEnabled = true
        configuration.userContentController.add(self, name: "nativeBridge")
        webView = WKWebView(frame: view.bounds, configuration: configuration)
        if #available(iOS 16.4, *) {
            webView.isInspectable = true
        }
        view.addSubview(webView)
        let url = URL(string: "http://cdn.example.com/notice.html")!
        webView.load(URLRequest(url: url))
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        if action == "token" {
            let token = UserDefaults.standard.string(forKey: "auth_token") ?? ""
            webView.evaluateJavaScript("window.onToken('\(token)')", completionHandler: nil)
        }
    }
}
