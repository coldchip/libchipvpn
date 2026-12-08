#include "log.h"
#include "util.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define ANSI_CLEAR_LINE  "\r\x1b[2K"
#define ANSI_CURSOR_HIDE "\x1b[?25l"
#define ANSI_CURSOR_SHOW "\x1b[?25h"
#define ANSI_MOUSE_ON    "\x1b[?1000h"
#define ANSI_MOUSE_OFF   "\x1b[?1000l"
#define ANSI_RESET       "\x1b[0m"
#define ANSI_DIM         "\x1b[90m"
#define ANSI_RED         "\x1b[31m"
#define ANSI_BRED        "\x1b[1;31m"
#define ANSI_BG_RED      "\x1b[1;37;41m"
#define ANSI_BCYN        "\x1b[1;36m"
#define ANSI_BMAG        "\x1b[1;35m"
#define ANSI_YELLOW      "\x1b[33m"

int chipvpn_log_current_level = CHIPVPN_LOG_INFO;

static struct {
	int fd;
	int color;
	int fd_is_tty;
	chipvpn_log_cb_t cb;
	void *userdata;
	char status[512];
	size_t status_len;
	bool tty_stdin_locked;
	bool tty_out_locked;
	int tty_out_fd;
	struct termios tty_orig;
} g_log = {
	.fd = STDOUT_FILENO,
	.color = -1,
	.fd_is_tty = -1,
	.cb = NULL,
	.userdata = NULL,
	.status = {0},
	.status_len = 0,
	.tty_stdin_locked = false,
	.tty_out_locked = false,
	.tty_out_fd = -1
};

static const char *const g_level_tags[] = {
	[CHIPVPN_LOG_NONE]  = "",
	[CHIPVPN_LOG_FATAL] = "FATAL",
	[CHIPVPN_LOG_ERROR] = "ERROR",
	[CHIPVPN_LOG_WARN]  = "WARN",
	[CHIPVPN_LOG_INFO]  = "INFO",
	[CHIPVPN_LOG_DEBUG] = "DEBUG"
};

static const char *const g_level_colors[] = {
	[CHIPVPN_LOG_NONE]  = "",
	[CHIPVPN_LOG_FATAL] = ANSI_BG_RED,
	[CHIPVPN_LOG_ERROR] = ANSI_BRED,
	[CHIPVPN_LOG_WARN]  = ANSI_YELLOW,
	[CHIPVPN_LOG_INFO]  = ANSI_BCYN,
	[CHIPVPN_LOG_DEBUG] = ANSI_BMAG
};

static bool chipvpn_log_is_tty(void) {
	if(g_log.cb || g_log.fd < 0) {
		return false;
	}
	if(g_log.fd_is_tty < 0) {
		g_log.fd_is_tty = isatty(g_log.fd) ? 1 : 0;
	}
	return g_log.fd_is_tty != 0;
}

static bool chipvpn_log_should_color(void) {
	if(g_log.color >= 0) {
		return g_log.color != 0;
	}
	return chipvpn_log_is_tty();
}

void chipvpn_log_set_level(int level) {
	chipvpn_log_current_level = level;
}

void chipvpn_log_set_fd(int fd) {
	g_log.fd = fd;
	g_log.fd_is_tty = (fd >= 0) ? (isatty(fd) ? 1 : 0) : 0;
}

void chipvpn_log_set_color(bool enable) {
	g_log.color = enable ? 1 : 0;
}

void chipvpn_log_set_callback(chipvpn_log_cb_t cb, void *userdata) {
	g_log.cb = cb;
	g_log.userdata = userdata;
}

void chipvpn_log_status_clear(void) {
	if(g_log.status_len == 0) {
		return;
	}
	g_log.status_len = 0;
	if(chipvpn_log_is_tty()) {
		ssize_t ignored = write(g_log.fd, ANSI_CLEAR_LINE, sizeof(ANSI_CLEAR_LINE) - 1);
		(void)ignored;
	}
}

void chipvpn_log_tty_unlock(void) {
	chipvpn_log_status_clear();

	if(g_log.tty_stdin_locked) {
		tcflush(STDIN_FILENO, TCIFLUSH);
		tcsetattr(STDIN_FILENO, TCSANOW, &g_log.tty_orig);
		g_log.tty_stdin_locked = false;
	}

	if(g_log.tty_out_locked) {
		if(g_log.tty_out_fd >= 0) {
			const char seq[] = ANSI_MOUSE_OFF ANSI_CURSOR_SHOW;
			ssize_t ignored = write(g_log.tty_out_fd, seq, sizeof(seq) - 1);
			(void)ignored;
		}
		g_log.tty_out_fd = -1;
		g_log.tty_out_locked = false;
	}
}

void chipvpn_log_tty_lock(void) {
	static bool atexit_registered = false;

	if(!chipvpn_log_is_tty()) {
		return;
	}

	if(!g_log.tty_stdin_locked && isatty(STDIN_FILENO)) {
		if(tcgetattr(STDIN_FILENO, &g_log.tty_orig) == 0) {
			struct termios raw = g_log.tty_orig;

			/* disable typing echo and line editing, keep Ctrl-C (ISIG) */
			raw.c_lflag &= (tcflag_t)~(ECHO | ECHOE | ECHOK | ECHONL | ICANON);
			raw.c_lflag |= ISIG;

			/* prevent Ctrl-S from freezing output and bell spam if buffer fills */
			raw.c_iflag &= (tcflag_t)~(IXON | IXOFF);
#ifdef IMAXBEL
			raw.c_iflag &= (tcflag_t)~IMAXBEL;
#endif
			/* ignore Ctrl-Z so the shell doesn't resume with echo/cursor off */
#ifdef _POSIX_VDISABLE
			raw.c_cc[VSUSP] = _POSIX_VDISABLE;
#endif

			if(tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0) {
				g_log.tty_stdin_locked = true;
			}
		}
	}

	if(!g_log.tty_out_locked) {
		const char seq[] = ANSI_CURSOR_HIDE ANSI_MOUSE_ON;
		ssize_t ignored = write(g_log.fd, seq, sizeof(seq) - 1);
		(void)ignored;
		g_log.tty_out_fd = g_log.fd;
		g_log.tty_out_locked = true;
	}

	if(!atexit_registered && (g_log.tty_stdin_locked || g_log.tty_out_locked)) {
		atexit(chipvpn_log_tty_unlock);
		atexit_registered = true;
	}
}

void chipvpn_log_status(const char *fmt, ...) {
	if(!chipvpn_log_is_tty()) {
		return;
	}

	const size_t prefix_len = sizeof(ANSI_CLEAR_LINE) - 1;
	memcpy(g_log.status, ANSI_CLEAR_LINE, prefix_len);

	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(g_log.status + prefix_len, sizeof(g_log.status) - prefix_len, fmt, ap);
	va_end(ap);

	if(n <= 0) {
		chipvpn_log_status_clear();
		return;
	}

	size_t max_text = sizeof(g_log.status) - prefix_len - 1;
	size_t text_len = ((size_t)n < max_text) ? (size_t)n : max_text;
	g_log.status_len = prefix_len + text_len;

	ssize_t ignored = write(g_log.fd, g_log.status, g_log.status_len);
	(void)ignored;
}

void chipvpn_log_write(int level, const char *fmt, ...) {
	char buf[512];
	const bool is_tty = chipvpn_log_is_tty();
	const bool use_color = chipvpn_log_should_color();
	const bool color_body = use_color &&
		(level == CHIPVPN_LOG_FATAL || level == CHIPVPN_LOG_ERROR || level == CHIPVPN_LOG_WARN);

	const char *prefix = is_tty ? ANSI_CLEAR_LINE : "";
	const char *suffix = color_body ? (ANSI_RESET "\n") : "\n";
	const size_t suffix_len = color_body ? (sizeof(ANSI_RESET "\n") - 1) : 1;
	const size_t max_text = sizeof(buf) - suffix_len - 1; /* room for suffix + '\0' */
	size_t pos = 0;

	const bool valid_lvl = (level >= CHIPVPN_LOG_FATAL && level <= CHIPVPN_LOG_DEBUG);
	const char *tag = valid_lvl ? g_level_tags[level] : "LOG";
	const unsigned long long ts = chipvpn_get_realtime() / 1000ULL;

	int n;
	if(use_color) {
		const char *tag_color = valid_lvl ? g_level_colors[level] : "";
		const char *body_color = "";
		if(level == CHIPVPN_LOG_FATAL) {
			body_color = ANSI_BRED;
		} else if(level == CHIPVPN_LOG_ERROR) {
			body_color = ANSI_RED;
		} else if(level == CHIPVPN_LOG_WARN) {
			body_color = ANSI_YELLOW;
		}
		n = snprintf(buf, max_text + 1, "%s" ANSI_DIM "[%llu]" ANSI_RESET " %s[%s]" ANSI_RESET " %s", prefix, ts, tag_color, tag, body_color);
	} else {
		n = snprintf(buf, max_text + 1, "%s[%llu] [%s] ", prefix, ts, tag);
	}

	if(n > 0) {
		pos = ((size_t)n < max_text) ? (size_t)n : max_text;
	}

	if(pos < max_text) {
		va_list ap;
		va_start(ap, fmt);
		n = vsnprintf(buf + pos, (max_text - pos) + 1, fmt, ap);
		va_end(ap);

		if(n > 0) {
			size_t rem = max_text - pos;
			pos += ((size_t)n < rem) ? (size_t)n : rem;
		}
	}

	if(pos > 0 && buf[pos - 1] == '\n') {
		pos--;
	}

	memcpy(buf + pos, suffix, suffix_len);
	pos += suffix_len;
	buf[pos] = '\0';

	if(g_log.cb) {
		g_log.cb(level, buf, pos, g_log.userdata);
	} else if(g_log.fd >= 0) {
		ssize_t ignored = write(g_log.fd, buf, pos);
		if(is_tty && g_log.status_len > 0) {
			ignored = write(g_log.fd, g_log.status, g_log.status_len);
		}
		(void)ignored;
	}
}