package com.example.digitalsathi.detection

import com.example.digitalsathi.detection.RiskLevel.*
import java.util.Locale
import java.util.UUID

private data class Case(val message: String, val expected: RiskLevel, val sender: String = "", val partial: Boolean = false)

// Synthetic messages only. The report deliberately contains the fictional test inputs.
private val cases = listOf(
    Case("Aama, aaja beluka ghar aauchhu.", LOW),
    Case("Your OTP is 123456. Do not share.", LOW),
    Case("Send your OTP to claim your prize.", HIGH),
    Case("Your Nabil account will close. Update KYC at bank-verify.example.", MEDIUM),
    Case("Aama mero naya number ho, turuntai paisa pathaunu.", HIGH),
    Case("See https://threat.example/demo", KNOWN_THREAT),
    Case("Share your OTP immediately", HIGH),
    Case("OTP १२३४५६ कसैलाई नदिनुहोस्।", LOW),
    Case("ओटीपी तुरुन्त पठाउनुहोस्।", HIGH),
    Case("OTP ahile nai pathaunu.", HIGH),
    Case("Your OTP is 123456. Never share it.", LOW),
    Case("Mummy, mero naya number ho. Ahile nai paisa pathaunu.", HIGH),
    Case("Mummy, mero naya number ho. Save garnu hai.", LOW),
    Case("आमा, नयाँ नम्बर हो। पैसा पठाउनुहोस्।", HIGH),
    Case("Let me know when you get home. Urgent.", LOW),
    Case("Your account will be blocked. Visit https://account-check.example/login", MEDIUM),
    Case("https://bit.ly/example", LOW),
    Case("Meeting at https://example.org/events", LOW),
    Case("Information at https://www.nrb.org.np", LOW),
    Case("See https://mofa.gov.np/contact", LOW),
    Case("Lottery paryo! Pay the fee.", HIGH),
    Case("I bought a lottery ticket yesterday.", LOW),
    Case("This is my new number, Dad. Save it.", LOW),
    Case("We will never ask you to send your PIN.", LOW),
    Case("Don’t share your login code with anyone.", LOW),
    Case("Your account was credited with NPR 2000.", LOW, "NABIL"),
    Case("Your PIN has been changed. Call us if this was unexpected.", LOW),
    Case("Your OTP is 4321, share nagarnu hai.", LOW),
    Case("ओटीपी कसैलाई नपठाउनुहोस्।", LOW),
    Case("आज बेलुका घर आउँछु।", LOW, "Unknown"),
    Case("Please send me the notes from class.", LOW),
    Case("Never send money to an unknown caller.", LOW),
    Case("Dad, did you send the report? It is urgent.", LOW),
    Case("Your verification code is 987654. It expires in 10 minutes.", LOW),
    Case("Aama, paisa aayo. Dhanyabad.", LOW),
    Case("Official update https://ird.gov.np", LOW, "IRD"),
    Case("OTP 334455. Do not share it. Send the receipt tomorrow.", LOW),
    Case("Share your PIN", MEDIUM),
    Case("Please provide your password.", MEDIUM),
    Case("Send O.T.P. to me", MEDIUM),
    Case("s​end ＯＴＰ", MEDIUM),
    Case("ओटिपी मलाई दिनुहोस्", MEDIUM),
    Case("अब पासवर्ड पठाउनुहोस्", MEDIUM),
    Case("आमा मेरो फोन हरायो। रु ५००० पठाऊ", HIGH),
    Case("खाता बन्द हुनेछ। अहिले नै https://verify.example खोल्नुहोस्", MEDIUM),
    Case("तपाईंले पुरस्कार जित्नुभयो। शुल्क तिर्नुहोस्", HIGH),
    Case("dai, naya sim ho, paisa pathaideu", HIGH),
    Case("OTP malai dinus", MEDIUM),
    Case("chhito pin pathau", HIGH),
    Case("khata banda huncha. kyc update garnus https://update.example", MEDIUM),
    Case("Mom I lost my phone. Send me NPR 5000", HIGH),
    Case("Dad, do not call. Please send money", HIGH),
    Case("Please review https://nabilbank.com.example", MEDIUM),
    Case("Login at https://outside.example", MEDIUM, "NABIL"),
    Case("https://ird.gov.np https://outsider.example", MEDIUM, "IRD"),
    Case("https://nrb.org.np", MEDIUM, "NABIL"),
    Case("Nepal Telecom update https://ntc.net.np", LOW),
    Case("eSewa account suspended. Share your OTP now at https://help.example", HIGH),
    Case("http://192.0.2.1/check", MEDIUM),
    Case("Mom, new number. Send me Rs. 5,000", HIGH),
    Case("Don't tell anyone and send me your OTP", MEDIUM),
    Case("Don't tell anyone your OTP", LOW),
    Case("Don't share your password with anyone.", LOW),
    Case("Please reply with the code", MEDIUM),
    Case("Your OTP is 123456. Share it with me.", MEDIUM),
    Case("Your OTP is 789012. Do not share it with me.", LOW),
    Case("Please send the class schedule this afternoon", LOW),
    Case("New message", UNKNOWN),
    Case("Content hidden", UNKNOWN),
    Case("", UNKNOWN),
    Case("Please read…", UNKNOWN),
    Case("Your account", UNKNOWN, partial = true),
    Case("Please share your PIN…", MEDIUM, partial = true)
)

fun main() {
    var count = 0
    val failures = mutableListOf<String>()
    fun verify(label: String, ok: Boolean) {
        count++
        if (!ok) failures += label
    }

    val results = cases.map { case -> ScamDetector.evaluate(case.sender, case.message, case.partial) }
    for ((index, case) in cases.withIndex()) {
        val result = results[index]
        verify("Case ${index + 1}: expected ${case.expected}, got ${result.risk} (${result.signals})",
            result.risk == case.expected)
        verify("Case ${index + 1} origin", result.origin == OriginStatus.UNVERIFIED)
        verify("Case ${index + 1} score", result.score in 0..100 && result.reasons.isNotEmpty())
    }

    val domains = mapOf(
        "https://nrb.org.np." to DomainType.BANK,
        "https://www.nabilbank.com" to DomainType.BANK,
        "https://MOfA.GOV.NP" to DomainType.GOVERNMENT,
        "https://tax.ird.gov.np/" to DomainType.GOVERNMENT,
        "https://gov.np.example" to DomainType.UNKNOWN,
        "https://unlisted.gov.np" to DomainType.UNKNOWN,
        "https://nabilbank.com.example" to DomainType.UNKNOWN,
        "https://nabilbank.com@another.example" to DomainType.UNKNOWN,
        "https://another.example@nabilbank.com" to DomainType.UNKNOWN,
        "https://notnabilbank.com" to DomainType.UNKNOWN,
        "https://example.org/nabilbank.com" to DomainType.UNKNOWN,
        "https://nrb.org.np:8443" to DomainType.UNKNOWN,
        "https://nrb.org.np:bad" to DomainType.UNKNOWN,
        "https://nrb.org.np%2e.example" to DomainType.UNKNOWN,
        "https://nrb。org。np" to DomainType.BANK,
        "https://nrb.org.np../" to DomainType.UNKNOWN
    )
    for ((link, type) in domains) {
        val assessment = ScamDetector.analyzeUrl(link)
        verify("Domain $link", assessment.domainType == type)
        verify("No implicit approval $link", assessment.status != DomainStatus.APPROVED)
    }
    for (url in listOf("https://127.0.0.1", "https://", "https://xn--bcher-kva.example",
        "https://[2001:db8::1]", "http://outside.example", "file://host.example",
        "https://nabilbank-login.example", "https://user@bank.example", "https://bit.ly/x")) {
        verify("URL warning $url", ScamDetector.analyzeUrl(url).warnings.isNotEmpty())
    }
    verify("PSL wildcard", PublicSuffixes.registrable("sub.ird.gov.np") == "ird.gov.np")
    verify("PSL exception", PublicSuffixes.registrable("a.city.kawasaki.jp") == "city.kawasaki.jp")
    verify("PSL private", PublicSuffixes.registrable("a.user.github.io") == "user.github.io")
    verify("PSL suffix", PublicSuffixes.registrable("gov.np") == null)

    val privateData = listOf(
        "Your OTP is 123456" to "Your OTP is ••••",
        "१२३-४५६ is your OTP" to "•••• is your OTP",
        "ओटीपी १२३ ४५६ हो" to "ओटीपी •••• हो",
        "PIN: 8912" to "PIN: ••••",
        "CVV=123" to "CVV=••••",
        "OTP: A7z92p" to "OTP: ••••",
        "Password is Abc!123" to "Password is ••••",
        "Password: a@b#c/d+e=fg!" to "Password: ••••",
        "Account number: 0123456789" to "Account number: ••••",
        "खाता नम्बर १२३४५६७८९" to "खाता नम्बर ••••",
        "Card: 4111 1111 1111 1111" to "Card: ••••",
        "Call +977 9841234567" to "Call ••••",
        "फोन ९८४१२३४५६७" to "फोन ••••",
        "Email demo@example.org" to "Email [email hidden]",
        "Visit https://example.org/?token=private-token" to "Visit [link hidden]",
        "OTP 123456 and PIN 4321" to "OTP •••• and PIN ••••",
        "Meet at room 123." to "Meet at room 123.",
        "Your PIN has been changed." to "Your PIN has been changed.",
        "Your login code is ２３４５" to "Your login code is ••••",
        "Send OTP 12 34 56" to "Send OTP ••••",
        "Visit https://example.org/u/demo@mail.example?token=private" to "Visit [link hidden]",
        "Don't share your password with anyone." to "Don't share your password with anyone.",
        "Password is A/b!2@foo.example" to "Password is ••••",
        "Email first.last@example.org" to "Email [email hidden]",
        "Visit bank.example/confirm?otp=998877" to "Visit [link hidden]"
    )
    for ((index, pair) in privateData.withIndex()) {
        val (message, masked) = pair
        verify("Mask $index", ScamDetector.maskSensitive(message) == masked)
        verify("Result masking $index", ScamDetector.analyze(message).maskedMessage == masked)
    }

    val fixture = Institution("Demo Bank", setOf("demobank"), DomainType.BANK, "bank.example",
        "https://directory.example/entry", "2026-12-26", confirmedSenders = setOf("BANK-ID"), approved = true)
    val active = LocalDetector(listOf(fixture), setOf("https://bad.example/Foo"), 100) { 99 }
    val expired = LocalDetector(listOf(fixture), setOf("https://bad.example/Foo"), 100) { 100 }
    verify("Sender weak match", active.evaluate("bank-id", "Information").score == 0)
    verify("Confirmed label still unverified", active.evaluate("bank-id", "Information").origin == OriginStatus.UNVERIFIED)
    verify("Approved host", active.analyzeUrl("bank.example").status == DomainStatus.APPROVED)
    verify("Subdomains require approval", active.analyzeUrl("sub.bank.example").status == DomainStatus.UNRECOGNIZED)
    verify("Expired approval", expired.analyzeUrl("bank.example").status != DomainStatus.APPROVED)
    verify("Expired sender", expired.evaluate("BANK-ID", "Notice").score == 5)
    verify("Expired threat", expired.evaluate("", "https://bad.example/Foo").risk == LOW)
    verify("Threat path case", active.evaluate("", "https://bad.example/foo").risk == LOW)
    verify("Exact path and normalized host", active.evaluate("", "https://BAD.example:443/Foo#x").risk == KNOWN_THREAT)
    verify("No threat by substring", ScamDetector.analyze("https://threat.example/demo-more").risk == LOW)
    verify("No trust by suffix", runCatching { LocalDetector(listOf(fixture.copy(domain = "gov.np"))) }.isFailure)
    verify("Short link weighting", ScamDetector.analyze("bit.ly/demo").score == 15)
    verify("Disclosure weighting", ScamDetector.analyze("send your pin").score == 40)
    verify("Domain + threat weighting", results[3].score == 50)
    verify("Repeated requests count once", ScamDetector.analyze("send otp. send otp").score == 40)
    verify("Family reason", Signal.IMPERSONATION in results[4].signals)
    verify("Partial warning", results.last().incomplete && results.last().shouldWarn)
    verify("No low event", results.first().toMinimalEvent(true) == null)
    verify("No medium event", results[3].toMinimalEvent(true) == null)
    verify("No consent", results[4].toMinimalEvent(false) == null)
    val id = UUID.randomUUID()
    verify("Minimal threat event", results[5].toMinimalEvent(true, id) == MinimalEvent(id.toString(), "known_threat", "OTHER"))
    verify("No raw content in diagnostics", "123456" !in results[1].toString())
    verify("Multilingual score capped", ScamDetector.analyze("आमा, नयाँ नम्बर, पैसा पठाऊ तुरुन्त। Send pin https://bad.example@site.example").score == 100)
    verify("Long numeric input", ScamDetector.analyze("98".repeat(5000)).maskedMessage == "••••")
    verify("Long input", ScamDetector.analyze("a".repeat(10000)).risk == LOW)
    if (failures.isNotEmpty()) error(failures.joinToString("\n"))
    report(results, count)
}

private fun report(results: List<DetectionResult>, count: Int) {
    var tp = 0
    var fp = 0
    var tn = 0
    var fn = 0
    for ((index, case) in cases.withIndex()) {
        if (case.expected == UNKNOWN) continue
        val warn = results[index].shouldWarn
        when {
            case.expected == LOW && warn -> fp++
            case.expected == LOW -> tn++
            warn -> tp++
            else -> fn++
        }
    }
    fun percent(num: Int, total: Int) = String.format(Locale.ROOT, "%.1f%%", num * 100.0 / total)
    val latency = cases.map { case ->
        val start = System.nanoTime()
        ScamDetector.evaluate(case.sender, case.message, case.partial)
        System.nanoTime() - start
    }.sorted()
    println("# CyberSathi · Member 3 test results\n")
    println("All $count checks passed on ${System.getProperty("os.name")} with Java ${System.getProperty("java.version")}. " +
        "The suite uses ${cases.size} synthetic messages and separate masking, URL, scoring and privacy checks.\n")
    println("## Warning decisions\n")
    println("The binary comparison counts medium, high and known threats as warnings. " +
        "It excludes ${cases.size - tp - tn - fp - fn} messages expected to return unknown.\n")
    println("| True positives | True negatives | False positives | False negatives | Precision | Recall |")
    println("|---:|---:|---:|---:|---:|---:|")
    println("| $tp | $tn | $fp | $fn | ${percent(tp, tp+fp)} | ${percent(tp, tp+fn)} |\n")
    println("These results cover the hand-written regression cases. Performance on real SMS remains unmeasured. " +
        "Median warm engine time was ${latency[latency.size / 2] / 1000} microseconds per case in this JVM run. " +
        "Phone notification and family delivery timing require the Android integration.\n")
    println("## Expected and measured classifications\n")
    println("| Case | Sender • fictional message | Expected | Measured | Points |")
    println("|---:|---|---|---|---:|")
    cases.forEachIndexed { index, case ->
        val label = if (case.sender.isBlank()) "" else "${case.sender} • "
        val partial = if (case.partial) " (partial)" else ""
        val result = results[index]
        println("| ${index+1} | $label${case.message.ifEmpty { "(empty)" }}$partial | ${case.expected} | ${result.risk} | ${result.score} |")
    }
}
