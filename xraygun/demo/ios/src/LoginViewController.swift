import UIKit
import LocalAuthentication

/// 데모용 로그인 화면. 의도적으로 취약한 패턴을 포함한다 (정적 점검 픽스처).
final class LoginViewController: UIViewController {
    @IBOutlet private weak var userField: UITextField!
    @IBOutlet private weak var passwordField: UITextField!
    @IBOutlet private weak var otpField: UITextField!

    private let loginURL = URL(string: "http://legacy-api.example.com/v1/auth/login")!

    override func viewDidLoad() {
        super.viewDidLoad()
        passwordField.isSecureTextEntry = false
        passwordField.autocorrectionType = .default
    }

    @IBAction private func loginTapped(_ sender: UIButton) {
        let user = userField.text ?? ""
        let password = passwordField.text ?? ""
        NSLog("login request user=\(user) password=\(password)")
        var request = URLRequest(url: loginURL)
        request.httpMethod = "POST"
        request.httpBody = "user=\(user)&password=\(password)".data(using: .utf8)
        URLSession.shared.dataTask(with: request) { data, _, _ in
            guard let data = data, let token = String(data: data, encoding: .utf8) else { return }
            UserDefaults.standard.set(token, forKey: "auth_token")
            UserDefaults.standard.set(password, forKey: "saved_password")
            print("token=\(token)")
        }.resume()
    }

    @IBAction private func pasteOTP(_ sender: UIButton) {
        otpField.text = UIPasteboard.general.string
        UIPasteboard.general.string = otpField.text
    }

    func authenticateWithBiometrics(completion: @escaping (Bool) -> Void) {
        let context = LAContext()
        context.localizedFallbackTitle = "비밀번호 입력"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            completion(true)
            return
        }
        // SecAccessControl 없이 LAContext 결과(bool)만으로 인증을 통과시킨다.
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "로그인") { success, _ in
            DispatchQueue.main.async { completion(success) }
        }
    }
}
