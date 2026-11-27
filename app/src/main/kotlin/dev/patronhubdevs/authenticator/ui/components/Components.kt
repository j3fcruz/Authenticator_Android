package dev.patronhubdevs.authenticator.ui.components

import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.Lock
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Backspace
import androidx.compose.material.icons.filled.AccountBalance
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Flight
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.LocalHospital
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.School
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.ShoppingCart
import androidx.compose.material.icons.filled.SportsEsports
import androidx.compose.material.icons.filled.Work
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.design.Accessibility
import dev.patronhubdevs.authenticator.feature.design.Dimens
import dev.patronhubdevs.authenticator.feature.vault.IconSpec
import dev.patronhubdevs.authenticator.ui.common.asString
import dev.patronhubdevs.authenticator.ui.theme.AvatarColors
import dev.patronhubdevs.authenticator.ui.theme.LocalPhdColors

/** Circular countdown; amber in the last seconds. Decorative for TalkBack (the card's description already reads the remaining time). */
@Composable
fun CountdownRing(progress: Float, secondsRemaining: Int, warning: Boolean, modifier: Modifier = Modifier) {
    val colors = LocalPhdColors.current
    val animated by animateFloatAsState(progress, animationSpec = tween(Dimens.ANIMATION_MILLIS), label = "countdown")
    Box(modifier.size(Dimens.RING_SIZE_DP.dp).clearAndSetSemantics { contentDescription = Accessibility.describeCountdown(secondsRemaining) }, contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(Dimens.RING_SIZE_DP.dp)) {
            val stroke = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round)
            drawArc(colors.ringTrack, 0f, 360f, false, style = stroke)
            drawArc(if (warning) colors.ringWarning else colors.ringActive, -90f, 360f * animated, false, style = stroke)
        }
        Text(secondsRemaining.toString(), style = MaterialTheme.typography.labelMedium, color = if (warning) colors.ringWarning else MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

fun builtinIcon(key: String?): ImageVector? = when (key) {
    "shield" -> Icons.Filled.Shield; "key" -> Icons.Filled.Key; "mail" -> Icons.Filled.Email; "bank" -> Icons.Filled.AccountBalance
    "wallet" -> Icons.Filled.AccountBalanceWallet; "cloud" -> Icons.Filled.Cloud; "code" -> Icons.Filled.Code; "game" -> Icons.Filled.SportsEsports
    "social" -> Icons.Filled.Groups; "shop" -> Icons.Filled.ShoppingCart; "work" -> Icons.Filled.Work; "school" -> Icons.Filled.School
    "health" -> Icons.Filled.LocalHospital; "travel" -> Icons.Filled.Flight; "phone" -> Icons.Filled.PhoneAndroid; "home" -> Icons.Filled.Home
    else -> null
}

@Composable
fun AccountAvatar(icon: IconSpec, showIcons: Boolean, modifier: Modifier = Modifier) {
    val bg = AvatarColors[icon.colorIndex % AvatarColors.size]
    Box(modifier.size(Dimens.ICON_SIZE_DP.dp).clip(CircleShape).background(bg).clearAndSetSemantics { }, contentAlignment = Alignment.Center) {
        val vector = if (showIcons) builtinIcon(icon.builtinKey) else null
        if (vector != null) Icon(vector, contentDescription = null, tint = Color.White)
        else Text(icon.letter, color = Color.White, style = MaterialTheme.typography.titleMedium)
    }
}

/** Message line under forms; errors use the error colour, information uses the success colour. */
@Composable
fun MessageText(message: UiText?, isError: Boolean, modifier: Modifier = Modifier) {
    if (message == null) return
    Text(message.asString(), modifier.fillMaxWidth().semantics { }, color = if (isError) MaterialTheme.colorScheme.error else LocalPhdColors.current.success, style = MaterialTheme.typography.bodyMedium)
}

@Composable
fun ScreenTitle(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)

/** Dots that show how many digits were typed — never the digits. */
@Composable
fun PinDots(length: Int, modifier: Modifier = Modifier) {
    Row(modifier.clearAndSetSemantics { contentDescription = Accessibility.describePinProgress(length) }, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        repeat(maxOf(length, 6).coerceAtMost(16)) { i ->
            Box(Modifier.size(14.dp).clip(CircleShape).background(if (i < length) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)))
        }
    }
}

/**
 * In-app PIN pad: digits never pass through the system keyboard (no IME learning/clipboard suggestions). Keys are 72 dp, labelled for TalkBack.
 * The layout is fixed (not shuffled) so it remains usable with accessibility services.
 */
@Composable
fun PinPad(onDigit: (Char) -> Unit, onBackspace: () -> Unit, onSubmit: () -> Unit, submitEnabled: Boolean, submitLabel: String, modifier: Modifier = Modifier) {
    val rows = listOf(listOf('1', '2', '3'), listOf('4', '5', '6'), listOf('7', '8', '9'))
    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        rows.forEach { row -> Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) { row.forEach { d -> PadKey(d.toString(), "Digit $d") { onDigit(d) } } } }
        Row(horizontalArrangement = Arrangement.spacedBy(20.dp), verticalAlignment = Alignment.CenterVertically) {
            FilledTonalIconButton(onClick = onBackspace, modifier = Modifier.size(Dimens.PIN_KEY_SIZE_DP.dp)) { Icon(Icons.AutoMirrored.Filled.Backspace, contentDescription = "Delete last digit") }
            PadKey("0", "Digit 0") { onDigit('0') }
            TextButton(onClick = onSubmit, enabled = submitEnabled, modifier = Modifier.size(Dimens.PIN_KEY_SIZE_DP.dp)) { Text(submitLabel, textAlign = TextAlign.Center) }
        }
    }
}

@Composable
private fun PadKey(label: String, description: String, onClick: () -> Unit) {
    Surface(onClick = onClick, shape = CircleShape, color = MaterialTheme.colorScheme.surfaceContainer, modifier = Modifier.size(Dimens.PIN_KEY_SIZE_DP.dp).semantics { contentDescription = description }) {
        Box(contentAlignment = Alignment.Center) { Text(label, style = MaterialTheme.typography.headlineMedium) }
    }
}

/**
 * Masked text entry for passphrases/backup passwords. The text lives only in this composable's in-memory state (never rememberSaveable,
 * never instance state) and is forwarded to the presenter on every change.
 */
@Composable
fun SecretField(label: String, onChange: (String) -> Unit, modifier: Modifier = Modifier, imeDone: () -> Unit = {}, keyboardType: KeyboardType = KeyboardType.Password) {
    var text by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }   // always starts hidden; not saved across recreation
    OutlinedTextField(
        value = text, onValueChange = { text = it; onChange(it) }, label = { Text(label) }, singleLine = true,
        leadingIcon = { androidx.compose.material3.Icon(androidx.compose.material.icons.Icons.Filled.Lock, contentDescription = null) },
        trailingIcon = {
            androidx.compose.material3.IconButton(onClick = { visible = !visible }) {
                androidx.compose.material3.Icon(
                    if (visible) androidx.compose.material.icons.Icons.Filled.VisibilityOff else androidx.compose.material.icons.Icons.Filled.Visibility,
                    contentDescription = if (visible) "Hide text" else "Show text",
                )
            }
        },
        visualTransformation = if (visible) androidx.compose.ui.text.input.VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType, imeAction = androidx.compose.ui.text.input.ImeAction.Done),
        keyboardActions = androidx.compose.foundation.text.KeyboardActions(onDone = { imeDone() }), modifier = modifier.fillMaxWidth(),
    )
}

@Composable
fun ConfirmDialog(title: String, body: String, confirmLabel: String, onConfirm: () -> Unit, onDismiss: () -> Unit, destructive: Boolean = false) {
    AlertDialog(
        onDismissRequest = onDismiss, title = { Text(title) }, text = { Text(body) },
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirmLabel, color = if (destructive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** Destructive actions require typing a phrase (e.g. REPLACE, ERASE VAULT); the button stays disabled until it matches. */
@Composable
fun TypedConfirmDialog(title: String, body: String, phrase: String, confirmLabel: String, onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var typed by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss, title = { Text(title) },
        text = { Column { Text(body); Spacer(Modifier.height(12.dp)); OutlinedTextField(typed, { typed = it }, label = { Text("Type $phrase") }, singleLine = true, modifier = Modifier.fillMaxWidth()) } },
        confirmButton = { TextButton(onClick = { onConfirm(typed) }, enabled = typed.trim() == phrase) { Text(confirmLabel, color = MaterialTheme.colorScheme.error) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
fun EmptyState(title: String, body: String, modifier: Modifier = Modifier, action: @Composable () -> Unit = {}) {
    Column(modifier.fillMaxWidth().padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Icon(Icons.Filled.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(56.dp))
        Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center, modifier = Modifier.semantics { heading() })
        Text(body, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
        action()
    }
}

@Composable
fun Gap(dp: Int) = Spacer(Modifier.height(dp.dp).width(dp.dp))
