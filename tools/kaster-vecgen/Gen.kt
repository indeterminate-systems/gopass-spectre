package app.passwordkaster.core
import app.passwordkaster.core.Kaster.PasswordType
import app.passwordkaster.core.Kaster.Scope

fun esc(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

fun main() {
    data class In(val u: String, val m: String, val d: String, val c: Int, val t: PasswordType, val s: Scope, val note: String)
    val ins = mutableListOf<In>()
    val U = "dummy-user"; val M = "dummy master secret 0"; val D = "example.com"
    for (t in PasswordType.values()) for (s in Scope.values()) ins += In(U, M, D, 1, t, s, "type x scope")
    for (c in listOf(0, 1, 2, 3, 255, 256, 65536, Int.MAX_VALUE, -1)) ins += In(U, M, D, c, PasswordType.Maximum, Scope.Authentication, "counter")
    ins += In("", M, D, 1, PasswordType.Long, Scope.Authentication, "empty username")
    ins += In(U, "", D, 1, PasswordType.Long, Scope.Authentication, "empty master")
    ins += In(U, M, "", 1, PasswordType.Long, Scope.Authentication, "empty site")
    ins += In(U, "dümmy sécret ✓", D, 1, PasswordType.Long, Scope.Authentication, "non-ascii master (utf8 safe)")
    ins += In("dümmy", M, D, 1, PasswordType.Long, Scope.Authentication, "non-ascii username: char length != byte length")
    ins += In(U, M, "bücher.example", 1, PasswordType.Long, Scope.Authentication, "IDN site: char length != byte length")
    ins += In(U, M, "xn--bcher-kva.example", 1, PasswordType.Long, Scope.Authentication, "punycode site")
    ins += In("u".repeat(200), M, D, 1, PasswordType.Long, Scope.Authentication, "long username: length byte >= 0x80")
    ins += In(U, M, "s".repeat(200) , 1, PasswordType.Long, Scope.Authentication, "long site name")
    ins += In("Bender", "BiteMyShinyMetalAss!", "benderbrau.robot", 1, PasswordType.Maximum, Scope.Authentication, "kaster upstream test vector")
    println("[")
    println(ins.joinToString(",\n") { i ->
        val p = Kaster.generatePassword(i.u, i.m, i.d, i.c, i.t, i.s)
        "  {\"user\":${esc(i.u)},\"secret\":${esc(i.m)},\"site\":${esc(i.d)},\"counter\":${i.c},\"type\":\"${i.t}\",\"scope\":\"${i.s}\",\"note\":${esc(i.note)},\"password\":${esc(p)}}"
    })
    println("]")
}
