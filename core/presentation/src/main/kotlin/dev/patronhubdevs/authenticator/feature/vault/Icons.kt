package dev.patronhubdevs.authenticator.feature.vault

import java.util.Locale

/** How an account is drawn: a built-in glyph from [IconCatalog], or a letter avatar with a deterministic accessible colour. */
data class IconSpec(val builtinKey: String?, val letter: String, val colorIndex: Int)

/**
 * Built-in icon set (generic glyphs, no third-party brand artwork). Custom icons are chosen from this set and stored as the entry's `iconKey`.
 * The Compose layer maps each key to a vector icon; [AVATAR_COLOR_COUNT] colours are defined there with verified contrast.
 */
object IconCatalog {
    val KEYS: List<String> = listOf("shield", "key", "mail", "bank", "wallet", "cloud", "code", "game", "social", "shop", "work", "school", "health", "travel", "phone", "home")
    const val AVATAR_COLOR_COUNT = 8

    /** Keyword -> glyph for automatic matching on the issuer name (lower-case contains). */
    private val KEYWORDS: List<Pair<String, String>> = listOf(
        "bank" to "bank", "paypal" to "wallet", "wallet" to "wallet", "coinbase" to "wallet", "binance" to "wallet", "revolut" to "bank",
        "mail" to "mail", "gmail" to "mail", "outlook" to "mail", "proton" to "mail",
        "github" to "code", "gitlab" to "code", "bitbucket" to "code", "stack" to "code",
        "aws" to "cloud", "azure" to "cloud", "cloud" to "cloud", "dropbox" to "cloud", "drive" to "cloud",
        "steam" to "game", "epic" to "game", "xbox" to "game", "playstation" to "game", "twitch" to "game",
        "twitter" to "social", "facebook" to "social", "instagram" to "social", "reddit" to "social", "discord" to "social", "linkedin" to "social", "mastodon" to "social",
        "amazon" to "shop", "ebay" to "shop", "shop" to "shop", "store" to "shop",
        "slack" to "work", "notion" to "work", "atlassian" to "work", "jira" to "work", "office" to "work",
        "university" to "school", "school" to "school", "edu" to "school",
        "health" to "health", "hospital" to "health",
        "airline" to "travel", "booking" to "travel", "airbnb" to "travel",
    )

    fun isValidKey(key: String?): Boolean = key != null && key in KEYS

    fun resolve(issuer: String?, accountName: String, iconKey: String?): IconSpec {
        val base = (issuer?.takeIf { it.isNotBlank() } ?: accountName).trim()
        val letter = base.firstOrNull { it.isLetterOrDigit() }?.toString()?.uppercase(Locale.ROOT) ?: "?"
        val color = Math.floorMod(base.lowercase(Locale.ROOT).hashCode(), AVATAR_COLOR_COUNT)
        if (isValidKey(iconKey)) return IconSpec(iconKey, letter, color)
        val lower = base.lowercase(Locale.ROOT)
        val guess = KEYWORDS.firstOrNull { lower.contains(it.first) }?.second
        return IconSpec(guess, letter, color)
    }
}

/** OTP presentation helpers. */
object OtpFormat {
    /** "123456" -> "123 456", "12345678" -> "1234 5678", "1234567" -> "1234 567". */
    fun group(code: String): String = when (code.length) {
        6 -> code.substring(0, 3) + " " + code.substring(3)
        8 -> code.substring(0, 4) + " " + code.substring(4)
        7 -> code.substring(0, 4) + " " + code.substring(4)
        else -> code
    }

    fun progress(secondsRemaining: Int, periodSeconds: Int): Float {
        if (periodSeconds <= 0) return 0f
        return (secondsRemaining.coerceIn(0, periodSeconds).toFloat() / periodSeconds)
    }
}
