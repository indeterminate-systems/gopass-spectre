plugins { kotlin("jvm") version "2.0.21"; application }
repositories { mavenCentral() }
dependencies { implementation("com.password4j:password4j:1.8.4") }
application { mainClass.set("app.passwordkaster.core.GenKt") }
kotlin { jvmToolchain(21) }
