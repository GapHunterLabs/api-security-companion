package dev.gaphunter.apisecuritycompanion.annotator

import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.testFramework.fixtures.BasePlatformTestCase

/**
 * Precision parity with secret-scanner-cli 0.3.2, through the real highlighting pipeline. The CLI read an unquoted
 * `KEY=value` in any file, so on 184 public repositories expressions such as `privateKey = environment("PRIVATE_KEY")`
 * made almost every false positive. Here an unquoted value is read only in dotenv files; source code is read as
 * string literals, so an expression is never a value. These tests keep it that way.
 */
class UnquotedValuePrecisionTest : BasePlatformTestCase() {

    private val entropyValue = "Tt9!kQ2#mZp7@Lc4dW1&"

    override fun tearDown() {
        try {
            ConfigSecretAnnotator.forceHeuristicForTests = null
        } finally {
            super.tearDown()
        }
    }

    private fun secretWarnings(fileName: String, text: String): List<String> {
        myFixture.configureByText(fileName, text)
        return myFixture.doHighlighting()
            .filter { it.severity == HighlightSeverity.WARNING && it.description?.startsWith("Potential secret") == true }
            .map { it.description }
    }

    fun testDotEnvVariantsReadUnquotedValues() {
        ConfigSecretAnnotator.forceHeuristicForTests = true
        for (name in listOf(".env", ".env.local", ".env.production", ".ENV.Staging", "docker.env")) {
            assertEquals(name, 1, secretWarnings(name, "DB_PASSWORD=$entropyValue\n").size)
        }
    }

    fun testOtherPlainTextFilesDoNotReadUnquotedValues() {
        ConfigSecretAnnotator.forceHeuristicForTests = true
        for (name in listOf("notes.txt", "environment.txt", "my.envelope", "env.txt")) {
            assertEquals(name, emptyList<String>(), secretWarnings(name, "DB_PASSWORD=$entropyValue\n"))
        }
    }

    fun testJavaExpressionsAreNotValuesButQuotedSecretsAre() {
        val expressions = """
            class Config {
                void load(java.util.Map<String, String> options) {
                    String privateKey = System.getenv("PRIVATE_KEY");
                    String password = options.get("DB_PASSWORD");
                }
            }
        """.trimIndent()
        assertEquals(emptyList<String>(), secretWarnings("Config.java", expressions))
        assertEquals(1, secretWarnings("Keys.java", "class Keys { String apiToken = \"$entropyValue\"; }").size)
    }

    fun testKotlinExpressionsAreNotValuesButQuotedSecretsAre() {
        val expressions = """
            fun environment(name: String): String = System.getenv(name) ?: ""
            val privateKey = environment("PRIVATE_KEY")
            val password = System.getProperty("DB_PASSWORD")
        """.trimIndent()
        assertEquals(emptyList<String>(), secretWarnings("Config.kt", expressions))
        assertEquals(1, secretWarnings("Keys.kt", "val apiToken = \"$entropyValue\"\n").size)
    }

    /**
     * The CLI 0.3.2 skips the name + entropy guess on lines over 2,000 characters, where its line regex read fragments
     * of minified JavaScript. The plugin does not scan JavaScript and reads JSON by key, so a minified JSON file keeps
     * its finding: a limit here would only hide a real one.
     */
    fun testAMinifiedJsonConfigStillReportsACredentialByKey() {
        ConfigSecretAnnotator.forceHeuristicForTests = true
        val filler = (1..120).joinToString(",") { "\"k$it\":\"value number $it\"" }
        val json = "{$filler,\"db_password\":\"$entropyValue\"}"
        assertTrue(json.length > 2000)
        assertEquals(1, secretWarnings("settings.json", json).size)
    }
}
