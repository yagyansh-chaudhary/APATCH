plugins {
    alias(libs.plugins.agp.app) apply false
    alias(libs.plugins.kotlin) apply false
    alias(libs.plugins.kotlin.compose.compiler) apply false
}

// Aligned with the ported engine version in KernelPatch/version (MAJOR.MINOR.PATCH
// = 0.13.9). This drives both buildConfigField "buildKPV" and the per-arch asset
// download URLs (kpimg-*, kptools-android*), so it must match the release tag that
// actually ships the x86/x86_64 artifacts.
project.ext.set("kernelPatchVersion", "0.13.9")

val androidMinSdkVersion by extra(26)
val androidTargetSdkVersion by extra(36)
val androidCompileSdkVersion by extra(36)
val androidBuildToolsVersion by extra("36.1.0")
val androidCompileNdkVersion by extra("29.0.14206865")
val managerVersionCode by extra(getVersionCode())
val managerVersionName by extra(getVersionName())
val branchName by extra(getBranch())
fun Project.exec(command: String): String? {
    return try {
        val execution = providers.exec {
            commandLine(command.split(" "))
            isIgnoreExitValue = true
        }
        val result = execution.result.get()
        if (result.exitValue == 0) execution.standardOutput.asText.get().trim() else null
    } catch (_: Exception) {
        // Source snapshots may have neither Git metadata nor a Git executable.
        null
    }
}

fun getGitCommitCount(): Int? = exec("git rev-list --count HEAD")?.toIntOrNull()

fun getGitDescribe(): String? = exec("git rev-parse --verify --short HEAD")

fun getVersionCode(): Int {
    System.getenv("APATCH_VERSION_CODE")?.toIntOrNull()?.let { return it }
    getGitCommitCount()?.let { return 10000 + it + 200 }
    // This source is also distributed as a snapshot without .git metadata.
    // Keep the version deterministic and suitable for update checks.
    return 11224
}

fun getBranch(): String {
    return System.getenv("APATCH_BRANCH") ?: exec("git rev-parse --abbrev-ref HEAD") ?: "port-x86-x86_64"
}

fun getVersionName(): String {
    return System.getenv("APATCH_VERSION_NAME") ?: getGitDescribe() ?: "x86-port"
}

tasks.register("printVersion") {
    doLast {
        println("Version code: $managerVersionCode")
        println("Version name: $managerVersionName")
    }
}
