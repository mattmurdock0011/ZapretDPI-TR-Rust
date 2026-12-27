package tr.zapretdpi.android.data

enum class EngineMode(val id: String) {
    VPN_ROOTLESS("vpn"),
    ROOT_ZAPRET2("root");

    companion object {
        fun fromId(id: String?): EngineMode = entries.firstOrNull { it.id == id } ?: VPN_ROOTLESS
    }
}

enum class FilterMode(val id: String) {
    ALL("all"),
    HOSTLIST("hostlist"),
    EXCLUDE("exclude");

    companion object {
        fun fromId(id: String?): FilterMode = entries.firstOrNull { it.id == id } ?: EXCLUDE
    }
}

enum class AppFilterMode(val id: String) {
    OFF("off"),
    ALLOW_ONLY("allow"),
    EXCLUDE("exclude");

    companion object {
        fun fromId(id: String?): AppFilterMode = entries.firstOrNull { it.id == id } ?: OFF
    }
}

enum class DnsProvider(
    val id: String,
    val label: String,
    val dohUrl: String?,
    val plainPrimary: String,
    val plainSecondary: String
) {
    DOH_CLOUDFLARE("doh_cloudflare", "Cloudflare DoH (1.1.1.1)", "https://1.1.1.1/dns-query", "1.1.1.1", "1.0.0.1"),
    DOH_GOOGLE("doh_google", "Google DoH (8.8.8.8)", "https://8.8.8.8/dns-query", "8.8.8.8", "8.8.4.4"),
    DOH_ADGUARD("doh_adguard", "AdGuard DoH (94.140.14.14)", "https://94.140.14.14/dns-query", "94.140.14.14", "94.140.15.15"),
    DOH_QUAD9("doh_quad9", "Quad9 DoH (9.9.9.9)", "https://9.9.9.9/dns-query", "9.9.9.9", "149.112.112.112"),
    PLAIN_CUSTOM("plain_custom", "Özel DNS / Custom", null, "8.8.8.8", "1.1.1.1");

    val isEncrypted: Boolean get() = dohUrl != null

    companion object {
        fun fromId(id: String?): DnsProvider = entries.firstOrNull { it.id == id } ?: DOH_GOOGLE
    }
}

enum class ThemeMode(val id: String) {
    SYSTEM("system"),
    DARK("dark"),
    LIGHT("light");

    companion object {
        fun fromId(id: String?): ThemeMode = entries.firstOrNull { it.id == id } ?: DARK
    }
}

enum class AppLanguage(val code: String, val nativeName: String) {
    TR("tr", "Türkçe"),
    EN("en", "English"),
    RU("ru", "Русский");

    companion object {
        fun fromCode(code: String?): AppLanguage = entries.firstOrNull { it.code == code } ?: TR
    }
}

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    STOPPING,
    ERROR
}

data class BypassPreset(
    val id: String,
    val titleTr: String,
    val titleEn: String,
    val titleRu: String,
    val descTr: String,
    val descEn: String,
    val descRu: String,
    val byedpiArgs: String,
    val nfqws2Args: String,
    val isCustom: Boolean = false
) {
    fun title(lang: AppLanguage): String = when (lang) {
        AppLanguage.TR -> titleTr
        AppLanguage.EN -> titleEn
        AppLanguage.RU -> titleRu
    }

    fun desc(lang: AppLanguage): String = when (lang) {
        AppLanguage.TR -> descTr
        AppLanguage.EN -> descEn
        AppLanguage.RU -> descRu
    }
}

object BuiltinPresets {
    val ALL: List<BypassPreset> = listOf(
        BypassPreset(
            id = "turk_global",
            titleTr = "Türkiye Global (Discord + Web + QUIC)",
            titleEn = "Turkey Global (Discord + Web + QUIC)",
            titleRu = "Турция Глобальный (Discord + Web + QUIC)",
            descTr = "TLS kayıt bölme, disorder, OOB ve UDP/QUIC paketi birleşimi. En geniş ISS uyumu.",
            descEn = "TLS record split, disorder, OOB and UDP/QUIC desync. Broadest ISP compatibility.",
            descRu = "Разделение TLS-записи, disorder, OOB и UDP/QUIC. Максимальная совместимость.",
            byedpiArgs = "-r 1+s -d 1 -o 2+s -a 1 -M h,d -A torst,ssl_err -q 1 -s 1+s",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --lua-desync="wssize:wsize=1:scale=6" --payload="tls_client_hello" --lua-desync="fake:blob=fake_default_tls:ip_ttl=5:ip6_ttl=5:tls_mod=rnd,dupsid,sni=google.com" --lua-desync="multisplit:pos=2:seqovl=#fake_default_tls:seqovl_pattern=fake_default_tls" --new --filter-tcp=80 --filter-l7=http --payload="http_req" --lua-desync="multisplit:pos=2" --new --filter-udp=443,51820,50000-65535 --filter-l7=quic,discord,stun,wireguard --payload="quic_initial,discord_ip_discovery,stun,wireguard_initiation,wireguard_cookie" --lua-desync="fake:blob=0x0000000000000000:ip_ttl=5:ip6_ttl=5:repeats=2""""
        ),
        BypassPreset(
            id = "turk_dual",
            titleTr = "Türkiye Çift Profil (Discord + Web/Roblox)",
            titleEn = "Turkey Dual Profile (Discord + Web/Roblox)",
            titleRu = "Турция Двойной профиль (Discord + Web/Roblox)",
            descTr = "Masaüstü sürümüyle birebir aynı çift profil (TLS + Discord UDP/QUIC).",
            descEn = "Matches the desktop dual profile (TLS ClientHello + Discord UDP/QUIC).",
            descRu = "Совпадает с десктопным двойным профилем (TLS + Discord UDP/QUIC).",
            byedpiArgs = "-r 1+s -d 1 -a 1 -A torst,ssl_err -o 1+s -r 1+s",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --lua-desync="wssize:wsize=1:scale=6" --payload="tls_client_hello" --lua-desync="multisplit:blob=fake_default_tls:tcp_seq=-3000:pos=2:nodrop:repeats=1" --lua-desync="multisplit:pos=10:seqovl=#fake_default_tls:seqovl_pattern=fake_default_tls" --new --filter-udp=443,50000-65535 --filter-l7=quic,discord,stun --payload="quic_initial,discord_ip_discovery,stun" --lua-desync="fake:blob=0x0000000000000000:ip_ttl=5:ip6_ttl=5:repeats=2""""
        ),
        BypassPreset(
            id = "turk_telekom",
            titleTr = "Türk Telekom",
            titleEn = "Turk Telekom",
            titleRu = "Turk Telekom",
            descTr = "Türk Telekom sabit ve fiber hatları için TLS kayıt bölme + disorder.",
            descEn = "TLS record splitting + disorder tuned for Turk Telekom broadband.",
            descRu = "Разделение TLS + disorder для сетей Turk Telekom.",
            byedpiArgs = "-r 1+s -d 1 -M h,d -A torst -s 2",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="multidisorder:pos=2:seqovl=1""""
        ),
        BypassPreset(
            id = "superonline",
            titleTr = "Superonline",
            titleEn = "Superonline",
            titleRu = "Superonline",
            descTr = "Superonline DPI için OOB + TLS SNI bölme ve otomatik yedekleme.",
            descEn = "OOB + TLS SNI splitting with automatic fallback for Superonline.",
            descRu = "OOB + разделение TLS SNI с автопереключением для Superonline.",
            byedpiArgs = "-o 1 -r 1+s -A torst,ssl_err -q 1+s -a 1",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="multidisorder:pos=2:seqovl=1""""
        ),
        BypassPreset(
            id = "vodafone",
            titleTr = "Vodafone",
            titleEn = "Vodafone",
            titleRu = "Vodafone",
            descTr = "Vodafone hatları için düşük TTL sahte TLS paketi + bölme.",
            descEn = "Low-TTL fake TLS packet + split tuned for Vodafone.",
            descRu = "Фейковый TLS-пакет с низким TTL + split для Vodafone.",
            byedpiArgs = "-f 1 -t 5 -n google.com -s 2 -a 1 -A torst -r 1+s -d 1",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="multisplit:blob=fake_default_tls:ip_ttl=5:ip6_ttl=5:pos=2:nodrop:repeats=1""""
        ),
        BypassPreset(
            id = "turkcell_mobile",
            titleTr = "Turkcell / Mobil Veri",
            titleEn = "Turkcell / Mobile Data",
            titleRu = "Turkcell / Мобильная сеть",
            descTr = "4.5G / 5G mobil operatörler için DisOOB + TLS bölme + UDP fake.",
            descEn = "DisOOB + TLS split + UDP fake for Turkish 4.5G/5G carriers.",
            descRu = "DisOOB + TLS split + UDP fake для мобильных операторов.",
            byedpiArgs = "-q 1 -r 1+s -a 1 -A torst,ssl_err -f -1 -t 5",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="fake:blob=0x00000000:ip_ttl=5:ip6_ttl=5:repeats=1""""
        ),
        BypassPreset(
            id = "custom",
            titleTr = "Özel Strateji (Manuel)",
            titleEn = "Custom Strategy (Manual)",
            titleRu = "Пользовательская стратегия",
            descTr = "Rootsuz (ByeDPI) ve Rootlu (Zapret2 LUA) parametrelerini kendiniz belirleyin.",
            descEn = "Define your own Rootless (ByeDPI) and Root (Zapret2 LUA) parameters.",
            descRu = "Укажите собственные параметры ByeDPI (без Root) и Zapret2 LUA (Root).",
            byedpiArgs = "-r 1+s -d 1 -o 1 -a 1",
            nfqws2Args = """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="multidisorder:pos=2:seqovl=1"""",
            isCustom = true
        )
    )

    fun findById(id: String): BypassPreset = ALL.firstOrNull { it.id == id } ?: ALL.first()
}

data class AppSettings(
    val engineMode: EngineMode = EngineMode.VPN_ROOTLESS,
    val activePresetId: String = "turk_global",
    val customByeDpiArgs: String = "-r 1+s -d 1 -o 1 -a 1",
    val customNfqws2Args: String = """--filter-tcp=443 --filter-l7=tls --payload="tls_client_hello" --lua-desync="multidisorder:pos=2:seqovl=1"""",
    val filterMode: FilterMode = FilterMode.EXCLUDE,
    val hostlist: List<String> = DEFAULT_HOSTLIST,
    val excludelist: List<String> = DEFAULT_EXCLUDELIST,
    val dnsProvider: DnsProvider = DnsProvider.DOH_GOOGLE,
    val customDnsServers: String = "8.8.8.8, 1.1.1.1",
    val enableIpv6: Boolean = false,
    val appFilterMode: AppFilterMode = AppFilterMode.OFF,
    val selectedAppPackages: Set<String> = emptySet(),
    val autoStartOnBoot: Boolean = false,
    val autoConnectOnLaunch: Boolean = false,
    val language: AppLanguage = AppLanguage.TR,
    val themeMode: ThemeMode = ThemeMode.DARK,
    val useDynamicColor: Boolean = false
) {
    fun effectiveByeDpiArgs(): String {
        val preset = BuiltinPresets.findById(activePresetId)
        return if (preset.isCustom) customByeDpiArgs.trim() else preset.byedpiArgs
    }

    fun effectiveNfqws2Args(): String {
        val preset = BuiltinPresets.findById(activePresetId)
        return if (preset.isCustom) customNfqws2Args.trim() else preset.nfqws2Args
    }

    companion object {
        val DEFAULT_HOSTLIST = listOf(
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "updates.discord.com",
            "dl.discordapp.net",
            "gateway.discord.gg",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "roblox.com",
            "wattpad.com",
            "instagram.com"
        )

        val DEFAULT_EXCLUDELIST = listOf(
            "com.tr",
            "gov.tr",
            "edu.tr",
            "bel.tr",
            "garanti.com.tr",
            "isbank.com.tr",
            "ziraatbank.com.tr",
            "yapikredi.com.tr",
            "akbank.com",
            "turkiye.gov.tr"
        )

        val DOH_EXCLUDE_DOMAINS = listOf(
            "dns.google",
            "cloudflare-dns.com",
            "dns.quad9.net",
            "dns.adguard-dns.com"
        )

        val DOH_EXCLUDE_IPS = listOf(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "94.140.14.14", "94.140.15.15"
        )
    }
}

data class RuntimeSnapshot(
    val connectionState: ConnectionState = ConnectionState.DISCONNECTED,
    val activeMode: EngineMode? = null,
    val rxBytesPerSec: Long = 0L,
    val txBytesPerSec: Long = 0L,
    val totalRxBytes: Long = 0L,
    val totalTxBytes: Long = 0L,
    val connectedSinceMs: Long = 0L,
    val dohRunning: Boolean = false,
    val activeDnsLabel: String = "",
    val activeEngineLabel: String = "",
    val rootAvailable: Boolean? = null,
    val nfqueueAvailable: Boolean? = null,
    val rootDetail: String = "",
    val lastError: String? = null
)

data class LogEntry(
    val id: Long,
    val timestamp: String,
    val tag: String,
    val level: Level,
    val message: String
) {
    enum class Level { INFO, WARN, ERROR }
}

data class DnsDomainResult(
    val domain: String,
    val systemIps: List<String>,
    val dohIps: List<String>,
    val elapsedMs: Long,
    val isPoisoned: Boolean,
    val error: String? = null
)

data class DnsDiagnosticReport(
    val isPoisoned: Boolean,
    val isOffline: Boolean,
    val totalMs: Long,
    val checks: List<DnsDomainResult>
)

data class ProfileScanResult(
    val presetId: String,
    val title: String,
    val success: Boolean,
    val latencyMs: Long,
    val detail: String
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    val labelLower: String = label.lowercase(java.util.Locale.ROOT),
    val packageLower: String = packageName.lowercase(java.util.Locale.ROOT)
)

data class UpdateInfo(
    val hasUpdate: Boolean,
    val currentVersion: String,
    val latestVersion: String,
    val releaseNotes: String,
    val releaseUrl: String,
    val downloadUrl: String? = null,
    val assetName: String? = null,
    val assetSize: Long = 0L,
    val expectedSha256: String? = null
)

sealed interface ApkDownloadState {
    data object Idle : ApkDownloadState
    data class Downloading(val downloadedBytes: Long, val totalBytes: Long, val percent: Int) : ApkDownloadState
    data object Verifying : ApkDownloadState
    data class Ready(val apkPath: String) : ApkDownloadState
    data class Error(val message: String) : ApkDownloadState
}
