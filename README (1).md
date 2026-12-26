# CyberSathi · Member 3

[Compiled library](CyberSathi-Engine.jar) · [Kotlin source](ScamDetector.kt) · [Test code](ScamDetectorChecks.kt) · [Measured results](Test-Results.md)

The local Kotlin engine accepts a sender label and message, checks for scam signals, and returns a risk assessment. It performs no network requests, sends no alerts, and stores no messages. It needs no Android permissions.

## Android handoff

The compiled library targets JVM 1.8 bytecode and uses the Kotlin standard library. It includes the Public Suffix List. Place it in `app/libs/` and add the dependency to the app module’s `build.gradle.kts`.

```kotlin
dependencies {
    implementation(files("libs/CyberSathi-Engine.jar"))
}
```

For a source build, use `ScamDetector.kt` under `app/src/main/java/com/example/digitalsathi/detection/` and place [the offline suffix list](resources/cybersathi/public_suffix_list.dat) under `app/src/main/resources/cybersathi/`. Choose one delivery method to avoid duplicate classes.

```kotlin
import com.example.digitalsathi.detection.ScamDetector

val assessment = ScamDetector.evaluate(sender, message, truncated = false)
val displayText = assessment.maskedMessage
val localWarning = assessment.shouldWarn
val event = assessment.toMinimalEvent(familyEnabled = hasCurrentConsent)
```

Use a worker thread for message analysis, especially while loading the offline directory on first use. Pass `truncated = true` if the notification is incomplete. The earlier `ScamDetector.analyze(message)`, `analyzeUrl(link)` and `maskSensitive(message)` entry points work without a sender.

`toMinimalEvent` produces only a UUID, severity and category for a high-risk or listed threat with consent. Retain the event ID across retries and recheck consent before delivery. Keep the original input and masked preview local. Masking covers common OTP, PIN, CVV, password, account, card, phone, email and web link formats. Free-form text can still identify someone.

## How to interpret a result

The score measures matched evidence. It is not a probability. Origin always remains unverified. A sender or domain match does not establish who sent the message.

| Output | Meaning |
|---|---|
| LOW | Under 30 points and no override. No obvious warning signs. |
| MEDIUM | 30–69 points or a risky claim with an unknown link. Warn locally. |
| HIGH | 70 points or a strong combination. Warn and allow a minimal event with consent. |
| KNOWN_THREAT | Exact offline list match. Score 100. |
| UNKNOWN | Hidden or partial input with insufficient evidence for a warning. |

The guide assigns 35 points for a disclosure request, 30 for an institution mismatch, 15 for urgency or account pressure, 20 for a reward or advance fee, 10 for a shortened link, and 5 for an unconfirmed sender. The engine adds 25 for payment requests, 40 for possible family impersonation and 30 for suspicious link structure. Repeated signals count once. Urgent or prize-linked disclosure requests and prize-linked payments trigger a high-risk override. Incomplete messages retain any detected warnings.

## Offline data

The bundled comparison directory includes Nepal Rastra Bank, Nabil Bank, NIC Asia Bank, Inland Revenue Department, Ministry of Foreign Affairs, Nepal Telecom and eSewa. All are reference-only examples. The date records the preparation of these examples. No sender ID or real institution has been approved by this build. A reference match can explain a claimed institution but never confers verified status.

For a reviewed snapshot, construct `LocalDetector(institutions, knownThreats, validUntilMillis)` using reviewed domain records and canonical web URLs. Replace the active instance only after validation. Exact domains are the default. Set `allowSubdomains` when approved. A stale snapshot loses sender and domain approvals and threat overrides. The default threat list contains one fictional URL, `https://threat.example/demo`. The match preserves path case and query, ignores fragments and normalizes default ports. The engine never follows shortened URLs.

The Mozilla Public Suffix List snapshot in `resources/cybersathi/` includes its version, upstream source and MPL 2.0 notice. It supports registrable-domain comparisons and prevents approving a public suffix. [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat)

## Reproduce the regression report

With Kotlin 2.1.21 and Java 21 on Linux, run from the member3 folder.

```sh
kotlinc ScamDetector.kt ScamDetectorChecks.kt -include-runtime -d checks.jar
java -cp "checks.jar:resources" com.example.digitalsathi.detection.ScamDetectorChecksKt
```

The report uses fictional messages. Phone notification handling, server delivery and mobile UI belong to the Android and backend integrations.
