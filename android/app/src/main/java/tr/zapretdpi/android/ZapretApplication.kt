package tr.zapretdpi.android

import android.app.Application
import tr.zapretdpi.android.data.SettingsRepository

class ZapretApplication : Application() {
    lateinit var settingsRepository: SettingsRepository
        private set

    override fun onCreate() {
        super.onCreate()
        settingsRepository = SettingsRepository(this)
    }
}
