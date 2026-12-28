package tr.zapretdpi.android.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.util.Locale

class SettingsRepository(context: Context) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences("zapret_dpi_tr_prefs", Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(readFromPrefs())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    val current: AppSettings get() = _settings.value

    private fun defaultDeviceLang(): AppLanguage {
        return when (Locale.getDefault().language.lowercase(Locale.US)) {
            "tr" -> AppLanguage.TR
            "ru" -> AppLanguage.RU
            "en" -> AppLanguage.EN
            else -> AppLanguage.TR
        }
    }

    private fun readFromPrefs(): AppSettings {
        val defaultLang = defaultDeviceLang()
        val rawHost = prefs.getString("hostlist", null)
        val rawExclude = prefs.getString("excludelist", null)
        val hostlist = if (rawHost == null) {
            AppSettings.DEFAULT_HOSTLIST
        } else {
            rawHost.lines().map { it.trim() }.filter { it.isNotEmpty() }
        }
        val excludelist = if (rawExclude == null) {
            AppSettings.DEFAULT_EXCLUDELIST
        } else {
            rawExclude.lines().map { it.trim() }.filter { it.isNotEmpty() }
        }
        val apps = prefs.getStringSet("selected_apps", emptySet())?.toSet() ?: emptySet()

        return AppSettings(
            engineMode = EngineMode.fromId(prefs.getString("engine_mode", EngineMode.VPN_ROOTLESS.id)),
            activePresetId = prefs.getString("active_preset", "turk_global") ?: "turk_global",
            customByeDpiArgs = prefs.getString("custom_byedpi_args", "-r 1+s -d 1 -o 1 -a 1") ?: "-r 1+s -d 1 -o 1 -a 1",
            customNfqws2Args = prefs.getString(
                "custom_nfqws2_args",
                """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="multidisorder:pos=2:seqovl=1""""
            ) ?: "",
            filterMode = FilterMode.fromId(prefs.getString("filter_mode", FilterMode.EXCLUDE.id)),
            hostlist = hostlist,
            excludelist = excludelist,
            dnsProvider = DnsProvider.fromId(prefs.getString("dns_provider", DnsProvider.DOH_GOOGLE.id)),
            customDnsServers = prefs.getString("custom_dns", "8.8.8.8, 1.1.1.1") ?: "8.8.8.8, 1.1.1.1",
            enableIpv6 = prefs.getBoolean("enable_ipv6", false),
            appFilterMode = AppFilterMode.fromId(prefs.getString("app_filter_mode", AppFilterMode.OFF.id)),
            selectedAppPackages = apps,
            autoStartOnBoot = prefs.getBoolean("auto_start_boot", false),
            autoConnectOnLaunch = prefs.getBoolean("auto_connect_launch", false),
            language = AppLanguage.fromCode(prefs.getString("language", defaultLang.code)),
            themeMode = ThemeMode.fromId(prefs.getString("theme_mode", ThemeMode.DARK.id)),
            useDynamicColor = prefs.getBoolean("use_dynamic_color", false)
        )
    }

    @Synchronized
    fun update(transform: (AppSettings) -> AppSettings) {
        val next = transform(_settings.value)
        _settings.value = next
        prefs.edit().apply {
            putString("engine_mode", next.engineMode.id)
            putString("active_preset", next.activePresetId)
            putString("custom_byedpi_args", next.customByeDpiArgs)
            putString("custom_nfqws2_args", next.customNfqws2Args)
            putString("filter_mode", next.filterMode.id)
            putString("hostlist", next.hostlist.joinToString("\n"))
            putString("excludelist", next.excludelist.joinToString("\n"))
            putString("dns_provider", next.dnsProvider.id)
            putString("custom_dns", next.customDnsServers)
            putBoolean("enable_ipv6", next.enableIpv6)
            putString("app_filter_mode", next.appFilterMode.id)
            putStringSet("selected_apps", next.selectedAppPackages)
            putBoolean("auto_start_boot", next.autoStartOnBoot)
            putBoolean("auto_connect_launch", next.autoConnectOnLaunch)
            putString("language", next.language.code)
            putString("theme_mode", next.themeMode.id)
            putBoolean("use_dynamic_color", next.useDynamicColor)
            apply()
        }
    }

    /** Writes hostlist.txt, excludelist.txt, doh_excludes.txt (domains), and ipset_excludes.txt (DoH IPs) into targetDir. */
    fun writeFilterFiles(targetDir: File): Pair<File, File> {
        targetDir.mkdirs()
        val s = _settings.value
        val hostFile = File(targetDir, "hostlist.txt")
        val excludeFile = File(targetDir, "excludelist.txt")

        hostFile.writeText(s.hostlist.joinToString("\n") + "\n")

        val mergedExcludes = LinkedHashSet<String>()
        s.excludelist.forEach { d ->
            val clean = d.trim().lowercase(Locale.US)
            if (clean.isNotEmpty()) mergedExcludes.add(clean)
        }
        AppSettings.DOH_EXCLUDE_DOMAINS.forEach { mergedExcludes.add(it) }
        excludeFile.writeText(mergedExcludes.joinToString("\n") + "\n")

        // Minimal DoH-only domain exclude file for FilterMode.ALL so user/default excludelist isn't applied
        val dohOnlyExclude = File(targetDir, "doh_excludes.txt")
        dohOnlyExclude.writeText(AppSettings.DOH_EXCLUDE_DOMAINS.joinToString("\n") + "\n")

        // Direct-IP DoH endpoints belong in an ipset (not SNI hostlist) so raw-IP TLS DoH is properly excluded
        val ipsetExclude = File(targetDir, "ipset_excludes.txt")
        ipsetExclude.writeText(AppSettings.DOH_EXCLUDE_IPS.joinToString("\n") + "\n")

        return hostFile to excludeFile
    }
}
