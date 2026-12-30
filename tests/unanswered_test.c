/* SPDX-License-Identifier: LGPL-3.0-or-later
 * A tunnel against a peer that can go silent: silence is counted, an answer
 * clears it, and stopping never waits for the tries that are left. */
#include "../src/wg_noise.c"
#include "../src/wireguard.c"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static uint8_t server_private[32], server_public[32];
static bool answering = true, offline = false, fast = true;
static uint8_t reply[sizeof(WgHandshakeResponse)];
static int reply_len = 0;
static WgMutex reply_mutex;
static int failures = 0;

#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); failures++; } } while (0)

static double seconds(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static void answer(const WgHandshakeInit* init) {
    WgHandshakeState st;
    uint8_t dh[32], key[32], client[32], temp[WG_HASH_LEN], zero[32] = {0}, eph[32];
    wg_handshake_init_state(&st, server_public);
    wg_mix_hash(&st, init->ephemeral, 32);
    wg_kdf1(st.chaining_key, st.chaining_key, init->ephemeral, 32);
    crypto_x25519(dh, server_private, init->ephemeral);
    wg_kdf2(st.chaining_key, key, st.chaining_key, dh, 32);
    CHECK(wg_aead_decrypt(client, key, 0, init->encrypted_static, sizeof(init->encrypted_static), st.hash, WG_HASH_LEN) == 0);
    wg_mix_hash(&st, init->encrypted_static, sizeof(init->encrypted_static));
    crypto_x25519(dh, server_private, client);
    wg_kdf2(st.chaining_key, key, st.chaining_key, dh, 32);
    wg_mix_hash(&st, init->encrypted_timestamp, sizeof(init->encrypted_timestamp));

    WgHandshakeResponse out = { .type = WG_MSG_HANDSHAKE_RESPONSE, .sender_index = 7, .receiver_index = init->sender_index };
    arc4random_buf(eph, 32);
    crypto_x25519_public_key(out.ephemeral, eph);
    wg_mix_hash(&st, out.ephemeral, 32);
    wg_kdf1(st.chaining_key, st.chaining_key, out.ephemeral, 32);
    crypto_x25519(dh, eph, init->ephemeral);
    wg_kdf1(st.chaining_key, st.chaining_key, dh, 32);
    crypto_x25519(dh, eph, client);
    wg_kdf1(st.chaining_key, st.chaining_key, dh, 32);
    wg_kdf3(st.chaining_key, temp, key, st.chaining_key, zero, 32);
    wg_mix_hash(&st, temp, WG_HASH_LEN);
    wg_aead_encrypt(out.encrypted_nothing, key, 0, NULL, 0, st.hash, WG_HASH_LEN);
    wg_mutex_lock(&reply_mutex);
    memcpy(reply, &out, sizeof(out));
    reply_len = sizeof(out);
    wg_mutex_unlock(&reply_mutex);
}

int wg_resolve_endpoint(WgTunnel* tun, const char* host, uint16_t port) { (void)tun; (void)host; (void)port; return WG_OK; }
int wg_socket_open(WgTunnel* tun) { tun->socket_fd = 3; return WG_OK; }
void wg_socket_close(WgTunnel* tun) { tun->socket_fd = -1; }
void wg_update_endpoint_from_recv(WgTunnel* tun) { (void)tun; }
uint32_t wg_random_index(void) { return arc4random() | 1U; }
uint64_t wg_time_now(void) { return (uint64_t)(seconds() * 1e9); }
void wg_sleep_ms(int ms) { usleep((useconds_t)ms * (fast ? 20 : 1000)); }
int wg_socket_send(WgTunnel* tun, const void* data, size_t len) {
    (void)tun;
    if (offline) return WG_ERR_SOCKET;
    if (answering && len == sizeof(WgHandshakeInit)) answer(data);
    return (int)len;
}
int wg_socket_recv(WgTunnel* tun, void* buf, size_t len, int timeout_ms) {
    (void)tun; (void)len;
    wg_mutex_lock(&reply_mutex);
    int got = reply_len;
    if (got) memcpy(buf, reply, (size_t)got);
    reply_len = 0;
    wg_mutex_unlock(&reply_mutex);
    if (got) return got;
    wg_sleep_ms(timeout_ms);
    return WG_ERR_TIMEOUT;
}

static WgTunnel* fresh(void) {
    WgConfig config = { .keepalive_interval = 1 };
    arc4random_buf(config.private_key, 32);
    memcpy(config.peer_public_key, server_public, 32);
    WgTunnel* tun = wg_init(&config);
    CHECK(tun != NULL);
    return tun;
}
static void* cancel_soon(void* tun) { usleep(200000); wg_cancel(tun); return NULL; }

int main(void) {
    wg_mutex_init(&reply_mutex, false);
    arc4random_buf(server_private, 32);
    crypto_x25519_public_key(server_public, server_private);

    WgTunnel* tun = fresh();
    CHECK(wg_connect(tun) == WG_OK);
    CHECK(wg_get_unanswered(tun) == 0);
    /* Only the receiving thread, so that nobody but the test renews keys. */
    CHECK(wg_thread_create(&tun->recv_thread, recv_thread_func, tun) == 0);

    /* An idle peer that answers is never counted, however often it is asked. */
    for (int i = 0; i < 5; i++) { CHECK(wg_rekey(tun) == WG_OK); CHECK(wg_get_unanswered(tun) == 0); }

    answering = false;
    CHECK(wg_rekey(tun) != WG_OK);
    CHECK(wg_get_unanswered(tun) >= 3);
    CHECK(wg_get_session_index(tun) != 0); /* what used to be taken for a live tunnel */

    answering = true;
    CHECK(wg_rekey(tun) == WG_OK);
    CHECK(wg_get_unanswered(tun) == 0);

    offline = true;
    for (int i = 0; i < 3; i++) CHECK(wg_rekey(tun) == WG_ERR_SOCKET);
    CHECK(wg_get_unanswered(tun) == 3);
    offline = false;

    /* Stopping in the middle of the tries. */
    wg_stop_cond_signal(&tun->stop_cond);
    wg_thread_join(&tun->recv_thread, NULL);
    wg_close(tun);
    tun = fresh();
    CHECK(wg_connect(tun) == WG_OK);
    CHECK(wg_start(tun) == WG_OK);
    answering = false; fast = false;
    tun->session.last_received = 1; /* long silent: the keepalive thread starts asking */
    sleep(2);
    CHECK(tun->session.rekey_in_progress);
    double from = seconds();
    wg_stop(tun);
    printf("stop during a rekey: %.0f ms\n", (seconds() - from) * 1000);
    CHECK(seconds() - from < 0.5);
    wg_close(tun);

    tun = fresh();
    pthread_t canceller;
    pthread_create(&canceller, NULL, cancel_soon, tun);
    from = seconds();
    CHECK(wg_connect(tun) != WG_OK);
    printf("cancelled connect: %.0f ms\n", (seconds() - from) * 1000);
    CHECK(seconds() - from < 0.7);
    pthread_join(canceller, NULL);
    wg_close(tun);

    puts(failures ? "FAILED" : "ok");
    return failures != 0;
}
