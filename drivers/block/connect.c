/* CSI connection manager. No I/O pump remains after handing sockets to the kernel. */
#include "control.h"
#include "map.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static size_t load(const char *path, void *target, size_t limit)
{
	FILE *file = fopen(path, "rb");
	size_t count;

	if (!file) {
		perror(path);
		exit(1);
	}
	count = fread(target, 1, limit, file);
	if (ferror(file) || fgetc(file) != EOF || ferror(file)) {
		fprintf(stderr, "cannot read bounded fixture input\n");
		exit(1);
	}
	fclose(file);
	return count;
}

static int connect_lane(SSL_CTX *context, const struct gm_block_route *route)
{
	const int family = route->family == 4 ? AF_INET : AF_INET6;
	struct sockaddr_in address4 = { .sin_family = AF_INET, .sin_port = htons(route->port) };
	struct sockaddr_in6 address6 = {
		.sin6_family = AF_INET6, .sin6_port = htons(route->port),
		.sin6_scope_id = route->scope, .sin6_flowinfo = htonl(route->flow),
	};
	char name[INET6_ADDRSTRLEN];
	const int nodelay = 1;
	int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	SSL *ssl = SSL_new(context);

	if (fd < 0 || !ssl || !inet_ntop(family, route->address, name, sizeof(name)))
		goto fail;
	/* Do not hold a WRITE's remaining TLS bytes behind the peer's delayed ACK. */
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay))) {
		perror("set Block owner TCP_NODELAY");
		goto fail;
	}
	memcpy(&address4.sin_addr, route->address, 4);
	memcpy(&address6.sin6_addr, route->address, 16);
	if (connect(fd, family == AF_INET ? (struct sockaddr *)&address4 : (struct sockaddr *)&address6,
		    family == AF_INET ? sizeof(address4) : sizeof(address6)) ||
	    !SSL_set_fd(ssl, fd) || !X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name) ||
	    SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK)
		goto fail;
	if (!BIO_get_ktls_send(SSL_get_wbio(ssl)) || !BIO_get_ktls_recv(SSL_get_rbio(ssl))) {
		fprintf(stderr, "kTLS is unavailable in one or both directions\n");
		SSL_free(ssl);
		close(fd);
		return -2;
	}
	if (SSL_pending(ssl) || SSL_has_pending(ssl)) {
		fprintf(stderr, "kTLS handoff requires an empty TLS input buffer\n");
		goto fail;
	}
	/* SSL_set_fd uses a non-owning BIO. Do not send a TLS close_notify at handoff. */
	SSL_free(ssl);
	return fd;
fail:
	ERR_print_errors_fp(stderr);
	SSL_free(ssl);
	if (fd >= 0)
		close(fd);
	return -1;
}

/* Hash the credentials that OpenSSL actually loaded, including the chain and trust store. */
static bool realm_digest(SSL_CTX *tls, const char *token, size_t token_bytes,
			 unsigned char realm[32])
{
	STACK_OF(X509_OBJECT) *trust = X509_STORE_get0_objects(SSL_CTX_get_cert_store(tls));
	STACK_OF(X509) *chain = NULL;
	EVP_MD_CTX *digest = EVP_MD_CTX_new();
	const EVP_MD *sha = EVP_sha256();
	unsigned char fingerprint[32];
	unsigned int bytes;
	bool ok = false;
	int index, count;

	if (!digest)
		return false;
	if (!EVP_DigestInit_ex(digest, sha, NULL) ||
	    !EVP_DigestUpdate(digest, &token_bytes, sizeof(token_bytes)) ||
	    !EVP_DigestUpdate(digest, token, token_bytes) ||
	    !X509_digest(SSL_CTX_get0_certificate(tls), sha, fingerprint, &bytes) ||
	    !EVP_DigestUpdate(digest, fingerprint, sizeof(fingerprint)))
		goto done;
	SSL_CTX_get0_chain_certs(tls, &chain);
	count = chain ? sk_X509_num(chain) : 0;
	if (!EVP_DigestUpdate(digest, &count, sizeof(count)))
		goto done;
	for (index = 0; index < count; index++) {
		if (!X509_digest(sk_X509_value(chain, index), sha, fingerprint, &bytes) ||
		    !EVP_DigestUpdate(digest, fingerprint, sizeof(fingerprint)))
			goto done;
	}
	count = sk_X509_OBJECT_num(trust);
	if (count <= 0 || !EVP_DigestUpdate(digest, &count, sizeof(count)))
		goto done;
	for (index = 0; index < count; index++) {
		X509_OBJECT *entry = sk_X509_OBJECT_value(trust, index);

		if (X509_OBJECT_get_type(entry) != X509_LU_X509 ||
		    !X509_digest(X509_OBJECT_get0_X509(entry), sha, fingerprint, &bytes) ||
		    !EVP_DigestUpdate(digest, fingerprint, sizeof(fingerprint)))
			goto done;
	}
	ok = EVP_DigestFinal_ex(digest, realm, &bytes) && bytes == 32;
done:
	EVP_MD_CTX_free(digest);
	OPENSSL_cleanse(fingerprint, sizeof(fingerprint));
	return ok;
}

static int connect_peer(int control, SSL_CTX *tls, struct gamja_block_peer *peer,
			const struct gm_block_route *route, bool optional)
{
	int fd, socket_fd;

	do {
		peer->initialize = 0;
		peer->has_channel = 0;
		fd = ioctl(control, GAMJA_BLOCK_PEER_GET, peer);
		if (!optional && fd < 0 && errno == EAGAIN) {
			const struct timespec delay = { .tv_nsec = 2000000 };

			nanosleep(&delay, NULL);
		} else {
			break;
		}
	} while (true);
	if (fd < 0) {
		if (errno == ENOTTY)
			return -3;
		if (!optional)
			perror("get Gamja owner channel");
		return -1;
	}
	if (!peer->initialize)
		return fd;
	socket_fd = connect_lane(tls, route);
	if (socket_fd >= 0) {
		int result = ioctl(fd, GAMJA_BLOCK_PEER_INSTALL, &socket_fd);

		close(socket_fd);
		if (!result)
			return fd;
		perror("install Gamja owner channel");
		socket_fd = -1;
	}
	if (peer->has_channel)
		return fd;
	close(fd);
	return socket_fd;
}

static void fill_shared_channels(int control, SSL_CTX *tls, struct gamja_block_peer *peer,
				 const struct gm_block_map *map, unsigned int first, unsigned int count)
{
	unsigned int lane;

	for (lane = first; lane < first + count; lane++) {
		int fd;

		peer->route.lane = lane;
		fd = connect_peer(control, tls, peer, &map->route[lane], true);
		if (fd >= 0)
			close(fd);
	}
}

static int existing(int control, unsigned long command, const gm_u8 *map, size_t len,
		    unsigned int lane)
{
	struct gamja_block_grant grant = {
		.map = (uintptr_t)map, .map_bytes = len, .lane = lane,
	};

	return ioctl(control, command, &grant);
}

/* Exit 3 means no device. Exit 4 means the authenticated connection lacks kTLS. */
int main(int argc, char **argv)
{
	const char *action = argc > 1 ? argv[1] : "";
	struct gamja_block_attach attach = {};
	struct gamja_block_peer peer = {};
	struct gamja_block_rebind update = {};
	gm_u8 previous[GM_BLOCK_MAP_IMAGE_MAX];
	gm_u8 image[GM_BLOCK_MAP_IMAGE_MAX];
	char token[1026];
	struct gm_block_map map;
	int fds[GM_BLOCK_MAP_MAX_ROUTES];
	int result = 1, control, index, attached = -1;
	unsigned int count = 0;
	SSL_CTX *tls = NULL;

	bool rebind_lane = !strcmp(action, "rebind-lane");
	bool opens = !strcmp(action, "open");
	bool shared = true;
	bool recovers = !strcmp(action, "recover");
	bool rebind = rebind_lane || !strcmp(action, "rebind");
	bool scoped = rebind_lane;
	unsigned int lane = 0;
	int expected;
	unsigned long command = 0;
	int map_arg = rebind ? 3 : 2;

	if (!strcmp(action, "detach-grant"))
		command = GAMJA_BLOCK_DETACH_GRANT;
	else if (!strcmp(action, "hold"))
		command = GAMJA_BLOCK_HOLD_GRANT;
	else if (!strcmp(action, "resume"))
		command = GAMJA_BLOCK_RESUME_GRANT;
	else if (!strcmp(action, "hold-lane"))
		command = GAMJA_BLOCK_HOLD_LANE;
	else if (!strcmp(action, "resume-lane"))
		command = GAMJA_BLOCK_RESUME_LANE;

	scoped |= command == GAMJA_BLOCK_HOLD_LANE || command == GAMJA_BLOCK_RESUME_LANE;
	expected = (rebind ? 8 : (opens || recovers) ? 7 : 3) + scoped;
	if (argc != expected || (!rebind && !opens && !recovers && !command && strcmp(action, "find"))) {
		fprintf(stderr, "usage: %s open/recover MAP TOKEN CA CERT KEY | rebind OLD MAP TOKEN CA CERT KEY | rebind-lane OLD MAP TOKEN CA CERT KEY LANE | find/hold/resume/detach-grant MAP | hold-lane/resume-lane MAP LANE\n", argv[0]);
		return 1;
	}
	if (scoped) {
		char *end;
		unsigned long value = strtoul(argv[argc - 1], &end, 10);

		if (end == argv[argc - 1] || *end || value >= GM_BLOCK_MAP_MAX_ROUTES)
			return 1;
		lane = value;
	}
	/* A refused spare TLS handshake must not kill an already staged attachment. */
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
		return 1;
	alarm(40);
	attach.map_bytes = load(argv[map_arg], image, sizeof(image));
	if (gm_block_map_decode(image, attach.map_bytes, &map))
		return 1;
	if (scoped && lane >= map.nr_routes)
		return 1;
	if (rebind) {
		update.previous.map = (uintptr_t)previous;
		update.previous.map_bytes = load(argv[2], previous, sizeof(previous));
		update.previous.lane = lane;
	}
	control = open("/dev/gamja-block-control", O_RDWR | O_CLOEXEC);
	if (control < 0) {
		if (errno == ENOENT || errno == ENODEV || errno == ENXIO)
			return strcmp(action, "open") ? 3 : 4;
		perror("open Gamja control");
		return 1;
	}
	if (command) {
		if (existing(control, command, image, attach.map_bytes, lane) < 0) {
			result = errno == ENOENT ? 3 : 1;
			if (result != 3)
				perror(action);
		} else {
			result = 0;
		}
		goto done;
	}

	if (!rebind) {
		index = existing(control, GAMJA_BLOCK_FIND, image, attach.map_bytes, 0);
		if (index >= 0) {
			if (!opens && !recovers)
				goto found;
			attached = index;
		} else if (errno != ENOENT) {
			perror("find Gamja grant");
			goto done;
		}
		if (index < 0 && (recovers || !strcmp(action, "find"))) {
			result = 3;
			goto done;
		}
	}

	attach.token_bytes = load(argv[map_arg + 1], token, sizeof(token));
	while (attach.token_bytes &&
	       (token[attach.token_bytes - 1] == '\n' || token[attach.token_bytes - 1] == '\r'))
		attach.token_bytes--;
	if (!attach.token_bytes || attach.token_bytes > 1024)
		goto done;

	tls = SSL_CTX_new(TLS_client_method());
	if (!tls)
		goto done;
	SSL_CTX_set_verify(tls, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_options(tls, SSL_OP_ENABLE_KTLS | SSL_OP_NO_RENEGOTIATION);
	if (!SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION) ||
	    !SSL_CTX_set_max_proto_version(tls, TLS1_2_VERSION) ||
	    !SSL_CTX_load_verify_locations(tls, argv[map_arg + 2], NULL) ||
	    !SSL_CTX_use_certificate_chain_file(tls, argv[map_arg + 3]) ||
	    !SSL_CTX_use_PrivateKey_file(tls, argv[map_arg + 4], SSL_FILETYPE_PEM) ||
	    !SSL_CTX_check_private_key(tls) ||
	    !realm_digest(tls, token, attach.token_bytes, peer.realm)) {
		ERR_print_errors_fp(stderr);
		goto done;
	}
	peer.route.map = (uintptr_t)image;
	peer.route.map_bytes = attach.map_bytes;
	while (count < (rebind_lane ? 1 : map.nr_routes)) {
		peer.route.lane = rebind_lane ? lane : count;
		peer.initialize = 0;
		fds[count] = connect_peer(control, tls, &peer, &map.route[peer.route.lane], false);
		if (fds[count] == -3) {
			shared = false;
			if (attached >= 0) {
				index = attached;
				goto found;
			}
			fds[count] = connect_lane(tls, &map.route[peer.route.lane]);
		}
		if (fds[count] < 0) {
			if (fds[count] == -2)
				result = 4;
			goto done;
		}
		count++;
	}
	attach.map = (uintptr_t)image;
	attach.sockets = (uintptr_t)fds;
	attach.token = (uintptr_t)token;
	attach.nr_sockets = count;
	if (attached >= 0) {
		index = ioctl(control, GAMJA_BLOCK_REFRESH, &attach);
		if (index < 0) {
			perror("verify Gamja owner channels");
			goto done;
		}
		goto found;
	}
	if (rebind) {
		update.next = attach;
		if (ioctl(control, rebind_lane ? GAMJA_BLOCK_REBIND_LANE : GAMJA_BLOCK_REBIND_GRANT, &update))
			perror("rebind Gamja volume");
		else {
			result = 0;
			if (shared)
				fill_shared_channels(control, tls, &peer, &map, rebind_lane ? lane : 0, count);
		}
		goto done;
	}
	for (index = 0; index < 32; index++) {
		attach.index = index;
		if (!ioctl(control, GAMJA_BLOCK_ATTACH, &attach)) {
			if (shared)
				fill_shared_channels(control, tls, &peer, &map, 0, count);
			goto found;
		}
		if (errno != EBUSY)
			break;
	}
	if (errno == EEXIST) {
		index = existing(control, GAMJA_BLOCK_FIND, image, attach.map_bytes, 0);
		if (index >= 0)
			goto found;
	}
	if (errno == EPROTONOSUPPORT)
		result = 4;
	perror("attach Gamja volume");
	goto done;
found:
	printf("%d\n", index);
	result = 0;
done:
	while (count)
		close(fds[--count]);
	close(control);
	SSL_CTX_free(tls);
	OPENSSL_cleanse(token, sizeof(token));
	return result;
}
