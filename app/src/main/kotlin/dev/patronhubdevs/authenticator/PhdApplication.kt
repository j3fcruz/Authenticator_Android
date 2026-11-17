package dev.patronhubdevs.authenticator

import android.app.Application
import dev.patronhubdevs.authenticator.core.security.AppLockObserver

class PhdApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        AppLockObserver(container).register(this)
    }
}
