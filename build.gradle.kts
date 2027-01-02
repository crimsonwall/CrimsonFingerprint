import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Detects browser fingerprinting technologies and the changes made as a result of fingerprinting, using static response analysis and an in-browser integrity probe."

zapAddOn {
    addOnName.set("Crimson Fingerprint")
    addOnStatus.set(AddOnStatus.BETA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsonfingerprint")
        helpSet {
            baseName.set("com.crimsonwall.crimsonfingerprint.resources.help.helpset")
        }
        extensions {
            register("com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint")
        }
        pscanrules {
            register("com.crimsonwall.crimsonfingerprint.scan.CrimsonFingerprintPassiveScanner")
        }
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-Xlint:processing"
    options.compilerArgs = options.compilerArgs - "-Werror"
}

dependencies {
    compileOnly("org.zaproxy:zap:2.17.0")
    compileOnly("biz.aQute.bnd:biz.aQute.bnd.annotation:7.2.3")
    compileOnly("com.google.code.findbugs:findbugs-annotations:3.0.1")
    // ZAP core does not expose org.json to add-ons; bundle it like CrimsonCaptcha.
    implementation("org.json:json:20231013")

    testImplementation("org.zaproxy:zap:2.17.0")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.mockito:mockito-core:5.14.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.10.2")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    // Avoid locking a real ZAP home while options/config classes are exercised headlessly.
    val zapTestHome = layout.buildDirectory.dir("test-zap-home").get().asFile
    systemProperty("user.home", zapTestHome.absolutePath)
    systemProperty("java.awt.headless", "true")
    doFirst { zapTestHome.mkdirs() }
}

spotless {
    java {
        clearSteps()
        removeUnusedImports()
        trimTrailingWhitespace()
        endWithNewline()
        licenseHeader(
            """
            /*
             * CrimsonFingerprint - Browser Fingerprinting and Anti-Detect Integrity Testing for ZAP.
             *
             * Renico Koen / Crimson Wall / 2026.
             *
             * Licensed under the Apache License, Version 2.0 (the "License");
             * you may not use this file except in compliance with the License.
             * You may obtain a copy of the License at
             *
             *     http://www.apache.org/licenses/LICENSE-2.0
             *
             * Unless required by applicable law or agreed to in writing, software
             * distributed under the License is distributed on an "AS IS" BASIS,
             * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
             * See the License for the specific language governing permissions and
             * limitations under the License.
             */
            """.trimIndent(),
        )
    }
}

// Optional MCP support. ZAP loads it only when the MCP add-on is present.
// The MCP add-on file: the property, then the ZAP home, then the copy beside Crimson Assist.
val mcpAddonJar =
    listOfNotNull(
        providers.gradleProperty("mcpAddonJar").orNull,
        "${System.getProperty("user.home")}/.ZAP/plugin/mcp-alpha-0.5.0.zap",
        "../crimsonassist/libs/mcp-alpha-0.5.0.zap",
    ).map { file(it) }.let { files -> files.firstOrNull { it.isFile } ?: files.last() }

if (mcpAddonJar.isFile) {
    zapAddOn {
        manifest {
            extensions {
                register("com.crimsonwall.crimsonfingerprint.mcp.ExtensionCrimsonFingerprintMcp") {
                    classnames {
                        allowed.set(listOf("com.crimsonwall.crimsonfingerprint.mcp"))
                    }
                    dependencies {
                        addOns {
                            register("mcp") {
                                version.set(">= 0.5.0")
                            }
                        }
                    }
                }
            }
        }
    }
    dependencies {
        "compileOnly"(files(mcpAddonJar))
    }
} else {
    logger.warn("MCP tools are NOT in this build. Use -PmcpAddonJar=<path of the mcp add-on file>.")
    sourceSets.named("main") {
        java.exclude("com/crimsonwall/crimsonfingerprint/mcp/**")
    }
}

// The zaproxy plugin also checks the format of each properties file. Gradle caches and build
// output of each level are not source, for example buildSrc/.gradle in a fresh copy.
spotless {
    format("properties") {
        targetExclude(
            "**/Messages_*_*.properties",
            "**/gradle.properties",
            "**/gradle-wrapper.properties",
            "**/.gradle/**",
            "**/build/**",
        )
    }
}
