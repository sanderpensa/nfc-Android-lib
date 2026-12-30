import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.gradle.api.tasks.testing.logging.TestLogEvent

// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    // No module applies the two Kotlin plugins. They put the catalog's Kotlin version on the
    // build classpath, so the Android Gradle plugin compiles with it and not with its own
    // older one.
    alias(libs.plugins.jetbrains.kotlin.android) apply false
    alias(libs.plugins.jetbrains.kotlin.jvm) apply false
    alias(libs.plugins.ksp) apply false
}

// Report every test on the console as it finishes. Gradle otherwise prints
// only a summary and a link to the HTML report, which is awkward when a
// failure is intermittent and you want to watch it happen — or not happen —
// across repeated runs.
subprojects {
    tasks.withType<Test>().configureEach {
        testLogging {
            events(TestLogEvent.PASSED, TestLogEvent.SKIPPED, TestLogEvent.FAILED)
            exceptionFormat = TestExceptionFormat.FULL
            showCauses = true
            showStackTraces = true
        }
    }
}
