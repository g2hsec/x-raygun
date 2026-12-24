import UIKit

/// 데모용 AppDelegate. URL 스킴 입력을 검증 없이 처리하고 탈옥·디버거 탐지가 없다 (정적 점검 픽스처).
@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        NSLog("DemoApp launched, build=\(Bundle.main.infoDictionary?["CFBundleVersion"] ?? "?")")
        return true
    }

    func application(_ app: UIApplication, open url: URL,
                     options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        // demoapp://open?target=<url> 의 target 을 검증 없이 WebView 로 전달한다.
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        if let target = components?.queryItems?.first(where: { $0.name == "target" })?.value {
            NotificationCenter.default.post(name: .openExternalURL, object: target)
        }
        return true
    }

    func applicationDidEnterBackground(_ application: UIApplication) {
        // 백그라운드 스냅샷 마스킹 없음
    }
}

extension Notification.Name {
    static let openExternalURL = Notification.Name("openExternalURL")
}
