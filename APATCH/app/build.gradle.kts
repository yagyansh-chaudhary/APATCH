@file:Suppress("UnstableApiUsage")

import com.android.build.gradle.tasks.PackageAndroidArtifact
import org.gradle.api.GradleException
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.net.URI

plugins {
    alias(libs.plugins.agp.app)
    alias(libs.plugins.kotlin.compose.compiler)
    alias(libs.plugins.ksp)
    alias(libs.plugins.lsplugin.apksign)
    alias(libs.plugins.lsplugin.resopt)
    id("kotlin-parcelize")
}

val androidCompileSdkVersion: Int by rootProject.extra
val androidCompileNdkVersion: String by rootProject.extra
val androidBuildToolsVersion: String by rootProject.extra
val androidMinSdkVersion: Int by rootProject.extra
val androidTargetSdkVersion: Int by rootProject.extra
val androidSourceCompatibility: JavaVersion by rootProject.extra
val androidTargetCompatibility: JavaVersion by rootProject.extra
val managerVersionCode: Int by rootProject.extra
val managerVersionName: String by rootProject.extra
val branchName: String by rootProject.extra
val kernelPatchVersion: String by rootProject.extra

apksign {
    storeFileProperty = "KEYSTORE_FILE"
    storePasswordProperty = "KEYSTORE_PASSWORD"
    keyAliasProperty = "KEY_ALIAS"
    keyPasswordProperty = "KEY_PASSWORD"
}

val ccache = System.getenv("PATH")?.split(File.pathSeparator)
    ?.map { File(it, "ccache") }?.firstOrNull { it.exists() }?.absolutePath

// Download a file with retries (used by the per-arch asset/lib download tasks below)
fun downloadFileRetry(url: String, dest: File, retries: Int = 3) {
    dest.parentFile?.mkdirs()
    var lastErr: Exception? = null
    repeat(retries) { attempt ->
        try {
            URI(url).toURL().openStream().use { input ->
                dest.outputStream().use { output -> input.copyTo(output) }
            }
            println(" - Downloaded $url -> ${dest.absolutePath}")
            return
        } catch (e: Exception) {
            lastErr = e
            println(" - Download attempt ${attempt + 1}/$retries failed for $url: $e")
        }
    }
    throw GradleException("Failed to download $url after $retries attempts: $lastErr")
}

// Register a task that downloads srcUrl into destPath if the file is missing.
// Call sites pass `project = project` for backward compatibility; the receiver
// is the project itself.
fun Project.registerDownloadTask(taskName: String, srcUrl: String, destPath: String, project: Project) {
    tasks.register(taskName) {
        doLast {
            val dest = file(destPath)
            if (dest.exists() && dest.length() > 0) {
                println(" - $destPath already present, skipping download")
            } else {
                downloadFileRetry(srcUrl, dest)
            }
        }
    }
}

val baseFlags = listOf(
    "-Wall", "-Qunused-arguments", "-fno-rtti", "-fvisibility=hidden",
    "-fvisibility-inlines-hidden", "-fno-exceptions", "-fno-stack-protector",
    "-fomit-frame-pointer", "-Wno-builtin-macro-redefined", "-Wno-unused-value",
    "-D__FILE__=__FILE_NAME__",
    "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON", "-Wno-unused", "-Wno-unused-parameter",
    "-Wno-unused-command-line-argument", "-Wno-incompatible-function-pointer-types",
    "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"
)

val baseArgs = mutableListOf(
    "-DANDROID_STL=none", "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
    "-DCMAKE_CXX_STANDARD=23", "-DCMAKE_C_STANDARD=23",
    "-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON", "-DCMAKE_VISIBILITY_INLINES_HIDDEN=ON",
    "-DCMAKE_CXX_VISIBILITY_PRESET=hidden", "-DCMAKE_C_VISIBILITY_PRESET=hidden"
).apply { if (ccache != null) add("-DANDROID_CCACHE=$ccache") }

android {
    namespace = "me.bmax.apatch"
    compileSdk = androidCompileSdkVersion
    ndkVersion = androidCompileNdkVersion
    buildToolsVersion = androidBuildToolsVersion

    buildTypes {
        debug {
            isDebuggable = true
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            externalNativeBuild {
                cmake {
                    arguments += listOf("-DCMAKE_CXX_FLAGS_DEBUG=-Og", "-DCMAKE_C_FLAGS_DEBUG=-Og")
                }
            }
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            multiDexEnabled = true
            vcsInfo.include = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            externalNativeBuild {
                cmake {
                    val relFlags = listOf(
                        "-flto", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-Wl,--exclude-libs,ALL",
                        "-Ofast", "-fmerge-all-constants", "-flto=full", "-ffat-lto-objects",
                        "-fno-semantic-interposition", "-fno-threadsafe-statics"
                    )
                    cppFlags += relFlags
                    cFlags += relFlags
                    arguments += listOf("-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_FLAGS_RELEASE=-O3 -DNDEBUG", "-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG")
                }
            }
        }
    }

    dependenciesInfo.includeInApk = false

    buildFeatures {
        aidl = true
        buildConfig = true
        compose = true
        prefab = true
    }

    defaultConfig {
        minSdk = androidMinSdkVersion
        targetSdk = androidTargetSdkVersion
        versionCode = managerVersionCode
        versionName = managerVersionName
        // Ship arm64-v8a and x86_64; 32-bit x86 remains experimental/unsupported.
        ndk.abiFilters.addAll(arrayOf("arm64-v8a", "x86_64"))
        externalNativeBuild {
            cmake {
                cppFlags += baseFlags + "-std=c++2b"
                cFlags += baseFlags + "-std=c2x"
                arguments += baseArgs
                abiFilters("arm64-v8a", "x86_64")
            }
        }
        buildConfigField("String", "buildKPV", "\"$kernelPatchVersion\"")
        base.archivesName = "APatch_${managerVersionCode}_${managerVersionName}_${branchName}"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        resources {
            excludes += "**"
            merges += "META-INF/com/google/android/**"
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.31.6"
        }
    }

    androidResources {
        generateLocaleConfig = true
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }

    android.sourceSets.named("main") {
        kotlin.directories += "build/generated/ksp/$name/kotlin"
        jniLibs.directories += "libs"
    }

    // Download tasks for each architecture
    registerDownloadTask(
        taskName = "downloadKpimgArm64",
        srcUrl = "https://github.com/bmax121/KernelPatch/releases/download/$kernelPatchVersion/kpimg-android",
        destPath = "${project.projectDir}/src/main/assets/kpimg-arm64",
        project = project
    )

    // The x86_64 payload and Android kptools are products of this source tree;
    // upstream 0.13.9 has no such release assets (its kpimg-x86 is bootstrap-only).
    // Prefer fresh build outputs, with porting/dist as an explicit snapshot fallback.
    tasks.register("stageKpimgX86_64") {
        val built = File(rootDir.parentFile, "KernelPatch/kernel/kpimg-x86")
        val snapshot = File(rootDir.parentFile, "porting/dist/kpimg-x86")
        val dest = file("${project.projectDir}/src/main/assets/kpimg-x86_64")
        doLast {
            val source = listOf(built, snapshot, dest).firstOrNull { it.isFile }
                ?: throw GradleException("x86_64 kpimg missing; run make x86 in KernelPatch/kernel first")
            if (source != dest) {
                dest.parentFile.mkdirs()
                source.copyTo(dest, overwrite = true)
            }
            println(" - Staged x86_64 kpimg from $source")
        }
    }

    registerDownloadTask(
        taskName = "downloadKptoolsArm64",
        srcUrl = "https://github.com/bmax121/KernelPatch/releases/download/$kernelPatchVersion/kptools-android",
        destPath = "${project.projectDir}/libs/arm64-v8a/libkptools.so",
        project = project
    )

    tasks.register("stageKptoolsX86_64") {
        val dest = file("${project.projectDir}/libs/x86_64/libkptools.so")
        val candidates = listOf(
            File(rootDir.parentFile, "KernelPatch/tools/build/android-x86_64/kptools"),
            File(rootDir.parentFile, "porting/dist/kptools-android-x86_64"),
            dest
        )
        doLast {
            val source = candidates.firstOrNull { it.isFile }
                ?: throw GradleException(
                    "x86_64 Android kptools missing; build KernelPatch/tools with the Android NDK first"
                )
            if (source != dest) {
                dest.parentFile.mkdirs()
                source.copyTo(dest, overwrite = true)
            }
            println(" - Staged x86_64 Android kptools from $source")
        }
    }

    // Compat kp version less than 0.10.7 exists only for upstream arm64.
    registerDownloadTask(
        taskName = "downloadCompatKpatchArm64",
        srcUrl = "https://github.com/bmax121/KernelPatch/releases/download/0.10.7/kpatch-android",
        destPath = "${project.projectDir}/libs/arm64-v8a/libkpatch.so",
        project = project
    )

    // Jailbreak mode: download KernelPatch ko for every supported kernel KMI and
    // package them into the APK assets so the app can load the matching one.
    val jailbreakKmis = listOf(
        "android12-5.10", "android13-5.10", "android13-5.15",
        "android14-5.15", "android14-6.1", "android15-6.6", "android16-6.12",
    )

    tasks.register("downloadJailbreakKo") {
        doLast {
            val assetsDir = File("${project.projectDir}/src/main/assets")
            assetsDir.mkdirs()
            jailbreakKmis.forEach { kmi ->
                val srcUrl =
                    "https://github.com/bmax121/KernelPatch/releases/download/$kernelPatchVersion/${kmi}_kernelpatch.ko"
                val destFile = File(assetsDir, "${kmi}_kernelpatch.ko")
                if (!destFile.exists()) {
                    println(" - Downloading $srcUrl to ${destFile.absolutePath}")
                    downloadFileRetry(srcUrl, destFile)
                } else {
                    println(" - $kmi kernelpatch.ko already present.")
                }
            }
        }
    }

    tasks.register<Copy>("mergeScripts") {
        into("${project.projectDir}/src/main/resources/META-INF/com/google/android")
        from(rootProject.file("${project.rootDir}/scripts/update_binary.sh")) {
            rename { "update-binary" }
        }
        from(rootProject.file("${project.rootDir}/scripts/update_script.sh")) {
            rename { "updater-script" }
        }
    }

    tasks.getByName("preBuild").dependsOn(
        "downloadKpimgArm64",
        "stageKpimgX86_64",
        "downloadKptoolsArm64",
        "stageKptoolsX86_64",
        "downloadCompatKpatchArm64",
        "downloadJailbreakKo",
        "mergeScripts",
    )

    // https://github.com/bbqsrc/cargo-ndk
    // cargo ndk -t arm64-v8a,x86_64 build --release
    tasks.register<Exec>("cargoBuild") {
        executable("cargo")
        args("ndk", "-t", "arm64-v8a,x86_64", "build", "--release")
        workingDir("${project.rootDir}/apd")
    }

    tasks.register<Copy>("buildApdArm64") {
        dependsOn("cargoBuild")
        from("${project.rootDir}/apd/target/aarch64-linux-android/release/apd")
        into("${project.projectDir}/libs/arm64-v8a")
        rename("apd", "libapd.so")
    }

    tasks.register<Copy>("buildApdX86_64") {
        dependsOn("cargoBuild")
        from("${project.rootDir}/apd/target/x86_64-linux-android/release/apd")
        into("${project.projectDir}/libs/x86_64")
        rename("apd", "libapd.so")
    }

    tasks.configureEach {
        if (name == "mergeDebugJniLibFolders" || name == "mergeReleaseJniLibFolders") {
            dependsOn("buildApdArm64", "buildApdX86_64")
        }
    }

    tasks.register<Exec>("cargoClean") {
        executable("cargo")
        args("clean")
        workingDir("${project.rootDir}/apd")
    }

    tasks.register<Delete>("apdClean") {
        dependsOn("cargoClean")
        delete(file("${project.projectDir}/libs/arm64-v8a/libapd.so"))
        delete(file("${project.projectDir}/libs/x86_64/libapd.so"))
    }

    tasks.clean {
        dependsOn("apdClean")
    }

    ksp {
        arg("compose-destinations.defaultTransitions", "none")
    }
}

// https://stackoverflow.com/a/77745844
tasks.withType<PackageAndroidArtifact> {
    doFirst { appMetadata.asFile.orNull?.writeText("") }
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget = JvmTarget.JVM_21
    }
}

dependencies {
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.core.splashscreen)
    implementation(libs.androidx.webkit)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.runtime.livedata)

    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)

    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)

    implementation(libs.compose.destinations.core)
    ksp(libs.compose.destinations.ksp)

    implementation(libs.com.github.topjohnwu.libsu.core)
    implementation(libs.com.github.topjohnwu.libsu.service)
    implementation(libs.com.github.topjohnwu.libsu.nio)
    implementation(libs.com.github.topjohnwu.libsu.io)

    implementation(libs.dev.rikka.rikkax.parcelablelist)

    implementation(libs.io.coil.kt.coil.compose)

    implementation(libs.kotlinx.coroutines.core)

    implementation(libs.me.zhanghai.android.appiconloader.coil)

    implementation(libs.sheet.compose.dialogs.core)
    implementation(libs.sheet.compose.dialogs.list)
    implementation(libs.sheet.compose.dialogs.input)

    implementation(libs.markdown)

    implementation(libs.ini4j)

    compileOnly(libs.cxx)
}
