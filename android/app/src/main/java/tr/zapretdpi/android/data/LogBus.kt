package tr.zapretdpi.android.data

import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

object LogBus {
    private const val MAX_ENTRIES = 400
    private val seq = AtomicLong(1L)
    private val _entries = MutableStateFlow<List<LogEntry>>(emptyList())
    val entries: StateFlow<List<LogEntry>> = _entries.asStateFlow()

    private fun nowStamp(): String =
        SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())

    @Synchronized
    fun log(tag: String, message: String, level: LogEntry.Level = LogEntry.Level.INFO) {
        when (level) {
            LogEntry.Level.INFO -> Log.i("ZapretDPI/$tag", message)
            LogEntry.Level.WARN -> Log.w("ZapretDPI/$tag", message)
            LogEntry.Level.ERROR -> Log.e("ZapretDPI/$tag", message)
        }
        val entry = LogEntry(
            id = seq.getAndIncrement(),
            timestamp = nowStamp(),
            tag = tag,
            level = level,
            message = message
        )
        val current = _entries.value
        val next = if (current.size >= MAX_ENTRIES) {
            current.drop(current.size - MAX_ENTRIES + 1) + entry
        } else {
            current + entry
        }
        _entries.value = next
    }

    fun info(tag: String, msg: String) = log(tag, msg, LogEntry.Level.INFO)
    fun warn(tag: String, msg: String) = log(tag, msg, LogEntry.Level.WARN)
    fun error(tag: String, msg: String) = log(tag, msg, LogEntry.Level.ERROR)

    @Synchronized
    fun clear(): List<LogEntry> {
        val prev = _entries.value
        _entries.value = emptyList()
        return prev
    }

    @Synchronized
    fun restore(previous: List<LogEntry>) {
        if (previous.isEmpty()) return
        val combined = (previous + _entries.value).takeLast(MAX_ENTRIES)
        _entries.value = combined
    }

    fun asPlainText(): String = _entries.value.joinToString("\n") {
        "[${it.timestamp}] [${it.level.name}] [${it.tag}] ${it.message}"
    }
}
