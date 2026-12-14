package com.xiyue.adshield.util

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager

data class InstalledApp(val label: String, val pkg: String)

object AppList {

    /** 列出所有带启动入口的应用（按名称排序）。 */
    fun load(context: Context): List<InstalledApp> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val list = try {
            pm.queryIntentActivities(intent, 0)
        } catch (e: Exception) {
            emptyList()
        }
        val seen = HashSet<String>()
        val result = ArrayList<InstalledApp>()
        for (info in list) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (pkg == context.packageName) continue
            if (!seen.add(pkg)) continue
            val label = try {
                info.loadLabel(pm).toString()
            } catch (e: Exception) {
                pkg
            }
            result.add(InstalledApp(label.ifBlank { pkg }, pkg))
        }
        return result.sortedWith(compareBy({ it.label.lowercase() }, { it.pkg }))
    }
}
