// CertProvider units: self mode (parses back, P-256, ~14-day validity,
// correct SHA-256, regenerated per instance), mkcert round-trips through
// PEM files and rejects mismatched pairs, cert-hash.js byte format, and
// NewServerSslCtx's key exchange (ML-KEM hybrid from a default client,
// classical fallback intact).
// Plain checks (not assert) so Release stays
// meaningful, following libquicsrt's style.

#include "gateway/cert.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <ios>
#include <iterator>
#include <string>
#include <unistd.h>
#include <vector>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/sha2.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace
{

bool g_ok = true;

bool Check(bool cond, const char* what)
{
    if (!cond)
    {
        g_ok = false;
        std::fprintf(stderr, "cert_test: FAIL: %s\n", what);
    }
    return cond;
}

std::string HexLower(const unsigned char* bytes, std::size_t len)
{
    static const char* kHex = "0123456789abcdef";
    std::string        out;
    for (std::size_t i = 0; i < len; ++i)
    {
        out.push_back(kHex[bytes[i] >> 4]);
        out.push_back(kHex[bytes[i] & 0x0f]);
    }
    return out;
}

std::string ReadFileOrEmpty(const std::string& path)
{
    std::ifstream in(path, std::ios::in | std::ios::binary);
    if (!in.is_open())
    {
        return {};
    }
    return std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

/// Unique temp paths under /tmp (PID + counter).
std::string TempPath(const char* suffix)
{
    static int counter = 0;
    return "/tmp/QuicSRTgw_cert_test_" + std::to_string(::getpid()) + "_" + std::to_string(counter++) + suffix;
}

void WriteFileOrThrow(const std::string& path, const std::string& content)
{
    std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

bool IsLowercaseHex64(const std::string& s)
{
    return s.size() == 64 &&
           std::ranges::all_of(s, [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

void TestSelfMode()
{
    const quicsrt::gateway::CertProvider p;
    Check(p.Mode() == quicsrt::gateway::CertMode::Self, "self: mode is Self");
    Check(p.PinnedHash(), "self: hash is pinned");

    // Parses back through the DER decoder.
    unsigned char* der  = nullptr;
    const int      dlen = i2d_X509(p.Cert(), &der);
    Check(dlen > 0, "self: cert marshals to DER");
    const unsigned char* walk   = der;
    auto*                parsed = d2i_X509(nullptr, &walk, dlen);
    Check(parsed != nullptr, "self: cert parses back via d2i_X509");
    X509_free(parsed);
    OPENSSL_free(der);

    // Key is EC P-256.
    const int key_type = EVP_PKEY_base_id(p.Key());
    Check(key_type == EVP_PKEY_EC, "self: key type is EC");
    const EC_KEY* ec = EVP_PKEY_get0_EC_KEY(p.Key());
    Check(ec != nullptr && EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) == NID_X9_62_prime256v1,
          "self: key curve is P-256");

    // Validity: notBefore <= now <= notAfter, notAfter - notBefore == 14 days.
    std::int64_t not_before = 0;
    std::int64_t not_after  = 0;
    Check(ASN1_TIME_to_posix(X509_getm_notBefore(p.Cert()), &not_before) == 1, "self: notBefore converts");
    Check(ASN1_TIME_to_posix(X509_getm_notAfter(p.Cert()), &not_after) == 1, "self: notAfter converts");
    const std::int64_t now = std::time(nullptr);
    Check(not_before <= now && now <= not_after, "self: cert currently valid");
    Check(not_after - not_before == 14LL * 24 * 60 * 60, "self: validity is exactly 14 days");

    // SHA-256: 64 lowercase hex chars and equal to an independently
    // computed digest of the DER (X509_digest vs our i2d+SHA256 path).
    const std::string hex = p.Sha256Hex();
    Check(IsLowercaseHex64(hex), "self: hash is 64 lowercase hex chars");
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned int  digest_len = 0;
    Check(X509_digest(p.Cert(), EVP_sha256(), digest, &digest_len) == 1 && digest_len == sizeof(digest),
          "self: X509_digest computes");
    Check(hex == HexLower(digest, digest_len), "self: hash matches independent digest");

    // SANs present: DNS:localhost, IP 127.0.0.1, IP ::1.
    void* sans_raw = X509_get_ext_d2i(p.Cert(), NID_subject_alt_name, nullptr, nullptr);
    Check(sans_raw != nullptr, "self: SAN extension present");
    if (sans_raw != nullptr)
    {
        const auto* sans = static_cast<const STACK_OF(GENERAL_NAME)*>(sans_raw);
        Check(sk_GENERAL_NAME_num(sans) == 3, "self: three SANs");
        const GENERAL_NAME* first = sk_GENERAL_NAME_value(sans, 0);
        Check(first != nullptr && first->type == GEN_DNS &&
                  std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(first->d.dNSName)),
                              static_cast<std::size_t>(ASN1_STRING_length(first->d.dNSName))) == "localhost",
              "self: first SAN is DNS:localhost");
        const GENERAL_NAME* second = sk_GENERAL_NAME_value(sans, 1);
        Check(second != nullptr && second->type == GEN_IPADD, "self: second SAN is an IP");
        const GENERAL_NAME* third = sk_GENERAL_NAME_value(sans, 2);
        Check(third != nullptr && third->type == GEN_IPADD, "self: third SAN is an IP");
        sk_GENERAL_NAME_pop_free(static_cast<STACK_OF(GENERAL_NAME)*>(sans_raw), GENERAL_NAME_free);
    }

    // PEM exports round-trip: the cert PEM carries a CERTIFICATE section,
    // the key PEM is PKCS#8 ("BEGIN PRIVATE KEY").
    const std::string cert_pem = p.CertPem();
    const std::string key_pem  = p.KeyPem();
    Check(cert_pem.find("-----BEGIN CERTIFICATE-----") != std::string::npos, "self: CertPem is a certificate PEM");
    Check(key_pem.find("-----BEGIN PRIVATE KEY-----") != std::string::npos, "self: KeyPem is PKCS#8");
}

void TestSelfModeRegenerates()
{
    const quicsrt::gateway::CertProvider a;
    const quicsrt::gateway::CertProvider b;
    Check(a.Sha256Hex() != b.Sha256Hex(), "self: two instances produce different hashes");
}

void TestMkcertRoundTrip()
{
    const std::string cert_path      = TempPath(".cert.pem");
    const std::string key_path       = TempPath(".key.pem");
    const std::string other_key_path = TempPath(".other.key.pem");

    try
    {
        const quicsrt::gateway::CertProvider self_provider;
        const quicsrt::gateway::CertProvider other_provider;
        WriteFileOrThrow(cert_path, self_provider.CertPem());
        WriteFileOrThrow(key_path, self_provider.KeyPem());
        WriteFileOrThrow(other_key_path, other_provider.KeyPem());

        // Round-trip: same cert DER, same hash, mkcert mode flags.
        const quicsrt::gateway::CertProvider mk(cert_path, key_path);
        Check(mk.Mode() == quicsrt::gateway::CertMode::Mkcert, "mkcert: mode is Mkcert");
        Check(!mk.PinnedHash(), "mkcert: hash not pinned");
        Check(mk.Sha256Hex() == self_provider.Sha256Hex(), "mkcert: hash round-trips");

        // Mismatched pair: second provider's key against first's cert.
        bool threw = false;
        try
        {
            const quicsrt::gateway::CertProvider bad(cert_path, other_key_path);
            (void)bad;
        }
        catch (const quicsrt::gateway::CertError& e)
        {
            threw = true;
            Check(std::string(e.what()).find("does not match") != std::string::npos, "mkcert: mismatch error is clear");
        }
        Check(threw, "mkcert: mismatched key rejected");

        // Missing file: clear error.
        threw = false;
        try
        {
            const quicsrt::gateway::CertProvider missing("/tmp/QuicSRTgw_cert_test_does_not_exist.pem", key_path);
            (void)missing;
        }
        catch (const quicsrt::gateway::CertError& e)
        {
            threw = true;
            Check(std::string(e.what()).find("cannot open") != std::string::npos,
                  "mkcert: missing file error is clear");
        }
        Check(threw, "mkcert: missing file rejected");
    }
    catch (...)
    {
        std::remove(cert_path.c_str());
        std::remove(key_path.c_str());
        std::remove(other_key_path.c_str());
        throw;
    }
    std::remove(cert_path.c_str());
    std::remove(key_path.c_str());
    std::remove(other_key_path.c_str());
}

void TestCertHashJs()
{
    // Self mode: hash form, exact byte format (no trailing newline).
    {
        const quicsrt::gateway::CertProvider p;
        const std::string                    js = p.BuildCertHashJs(4433);
        Check(js == "window.CERT_HASH = \"" + p.Sha256Hex() + "\";\nwindow.WT_PORT = 4433;",
              "cert-hash.js: self form matches the format byte-for-byte");
        Check(js.starts_with("window.CERT_HASH = "), "cert-hash.js: starts with window.CERT_HASH assignment");
    }

    // Mkcert mode: null form.
    {
        const quicsrt::gateway::CertProvider self_provider;
        const std::string                    cert_path = TempPath(".cert.pem");
        const std::string                    key_path  = TempPath(".key.pem");
        WriteFileOrThrow(cert_path, self_provider.CertPem());
        WriteFileOrThrow(key_path, self_provider.KeyPem());

        const quicsrt::gateway::CertProvider mk(cert_path, key_path);
        const std::string                    js = mk.BuildCertHashJs(8443);
        Check(js == "window.CERT_HASH = null;\nwindow.WT_PORT = 8443;", "cert-hash.js: mkcert form is the null form");

        std::remove(cert_path.c_str());
        std::remove(key_path.c_str());
    }
}

// One in-process TLS 1.3 handshake (memory BIOs, no sockets) between a
// server built by NewServerSslCtx and a client restricted to client_groups
// (nullptr = library defaults). Fills in the group each side ended on;
// false when the handshake did not finish.
bool HandshakeGroups(SSL_CTX*       server_ctx,
                     const char*    client_groups,
                     std::uint16_t* server_group,
                     std::uint16_t* client_group)
{
    bssl::UniquePtr<SSL_CTX> client_ctx(SSL_CTX_new(TLS_client_method()));
    bssl::UniquePtr<SSL>     server(SSL_new(server_ctx));
    bssl::UniquePtr<SSL>     client(client_ctx ? SSL_new(client_ctx.get()) : nullptr);
    if (!client_ctx || !server || !client)
    {
        return false;
    }
    SSL_CTX_set_verify(client_ctx.get(), SSL_VERIFY_NONE, nullptr);
    if (client_groups != nullptr && SSL_set1_groups_list(client.get(), client_groups) != 1)
    {
        return false;
    }

    BIO* s_read  = BIO_new(BIO_s_mem());
    BIO* s_write = BIO_new(BIO_s_mem());
    BIO* c_read  = BIO_new(BIO_s_mem());
    BIO* c_write = BIO_new(BIO_s_mem());
    if (s_read == nullptr || s_write == nullptr || c_read == nullptr || c_write == nullptr)
    {
        BIO_free(s_read);
        BIO_free(s_write);
        BIO_free(c_read);
        BIO_free(c_write);
        return false;
    }
    // SSL_set_bio takes ownership: the BIOs live and die with the SSLs, the
    // raw handles below are only used to pump between them.
    SSL_set_bio(server.get(), s_read, s_write);
    SSL_set_bio(client.get(), c_read, c_write);
    SSL_set_accept_state(server.get());
    SSL_set_connect_state(client.get());

    auto pump = [](BIO* from, BIO* to)
    {
        const int pending = BIO_pending(from);
        if (pending > 0)
        {
            std::vector<char> buf(static_cast<std::size_t>(pending));
            BIO_read(from, buf.data(), pending);
            BIO_write(to, buf.data(), pending);
        }
    };
    for (int i = 0; i < 8 && !(SSL_is_init_finished(server.get()) && SSL_is_init_finished(client.get())); ++i)
    {
        SSL_do_handshake(client.get());
        pump(c_write, s_read);
        SSL_do_handshake(server.get());
        pump(s_write, c_read);
    }
    if (!SSL_is_init_finished(server.get()) || !SSL_is_init_finished(client.get()))
    {
        return false;
    }
    *server_group = SSL_get_group_id(server.get());
    *client_group = SSL_get_group_id(client.get());
    return true;
}

// The server's listeners take their key exchange from the linked BoringSSL's
// defaults (no group list is set anywhere in the gateway), so a classical-only
// default here would ship a classical-only tunnel. Mirrors libquicsrt's
// tls_groups_test, which guards the same default on the client side.
void TestServerSslCtxKeyExchange()
{
    const quicsrt::gateway::CertProvider provider;
    SSL_CTX*                             server_ctx = quicsrt::gateway::NewServerSslCtx(provider);
    Check(server_ctx != nullptr, "ssl_ctx: NewServerSslCtx builds the server context");
    if (server_ctx == nullptr)
    {
        return;
    }

    std::uint16_t server_group = 0;
    std::uint16_t client_group = 0;
    Check(HandshakeGroups(server_ctx, nullptr, &server_group, &client_group),
          "ssl_ctx: default client handshake completes");
    Check(server_group == SSL_GROUP_X25519_MLKEM768, "ssl_ctx: default client negotiates X25519MLKEM768");
    Check(client_group == SSL_GROUP_X25519_MLKEM768, "ssl_ctx: client sees the same group");

    server_group = client_group = 0;
    Check(HandshakeGroups(server_ctx, "X25519", &server_group, &client_group),
          "ssl_ctx: classical client handshake completes");
    Check(server_group == SSL_GROUP_X25519, "ssl_ctx: classical client falls back to X25519");

    SSL_CTX_free(server_ctx);
}

} // namespace

int main()
{
    TestSelfMode();
    TestSelfModeRegenerates();
    TestMkcertRoundTrip();
    TestCertHashJs();
    TestServerSslCtxKeyExchange();
    if (!g_ok)
    {
        std::fprintf(stderr, "cert_test: FAILURES\n");
        return 1;
    }
    std::printf("cert_test: OK\n");
    return 0;
}
