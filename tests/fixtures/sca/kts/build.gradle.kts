// Kotlin DSL 픽스처
plugins {
    id("com.android.library")
}

dependencies {
    implementation("io.sentry:sentry-android:6.0.0")
    api("com.squareup.okhttp3:logging-interceptor:4.9.0")
    implementation(libs.androidx.core)
    testImplementation("junit:junit:4.13.2")
}
