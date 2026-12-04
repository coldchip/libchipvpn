AUTOMAKE_OPTIONS = subdir-objects foreign serial-tests
ACLOCAL_AMFLAGS = -I m4 ${ACLOCAL_FLAGS}

AM_CPPFLAGS = -I$(top_srcdir)/src -I$(top_srcdir)/tests

LIB_SOURCES = src/firewall.c src/log.c src/ratelimit.c src/peerlookup.c src/chipvpn.c src/packet.c src/queue.c src/noise.c src/cookie.c src/blake2s.c src/base64.c src/ipc.c src/udp.c src/chacha20poly1305.c src/curve25519.c src/config.c src/peer.c src/address.c src/device.c src/list.c src/util.c src/chacha20.c src/poly1305.c src/bitmap.c

bin_PROGRAMS = chipvpn
chipvpn_SOURCES = src/main.c $(LIB_SOURCES)

check_PROGRAMS = tests/test_crypto tests/test_noise tests/test_network tests/test_protocol
TESTS = $(check_PROGRAMS)

tests_test_crypto_SOURCES   = tests/test_crypto.c $(LIB_SOURCES)
tests_test_noise_SOURCES    = tests/test_noise.c $(LIB_SOURCES)
tests_test_noise_LDFLAGS    = -Wl,--wrap=chipvpn_get_tick
tests_test_network_SOURCES  = tests/test_network.c $(LIB_SOURCES)
tests_test_protocol_SOURCES = tests/test_protocol.c $(LIB_SOURCES)

CFLAGS  = -O3 -std=gnu99 -Wall -Wextra
LDFLAGS = -s
LDADD = 

MAINTAINERCLEANFILES =                                  \
        aclocal.m4 config.guess config.xml              \
        config.h.in config.sub configure install-sh     \
        ltconfig ltmain.sh missing mkinstalldirs        \
        stamp-h.in

distclean-local:
	-(cd $(top_srcdir) && rm -rf autom4te*.cache autoscan.*)
	-(cd $(top_srcdir) && rm -rf $(PACKAGE)-*)

mrproper: distclean-local clean
	-(cd $(top_srcdir) && rm -rf autom4te.cache config.h config.log)
	-(cd $(top_srcdir) && rm -rf config.status libtool stamp-h1)
	-(cd $(top_srcdir) && rm -rf auxdir)
	-(cd $(top_srcdir) && rm -f configure configure.ac~)
	-(cd $(top_srcdir) && rm -f aclocal.m4 config.h.in config.h.in~)
	-(cd $(top_srcdir)/m4 && rm -f libtool.m4 ltoptions.m4)
	-(cd $(top_srcdir)/m4 && rm -f ltsugar.m4 ltversion.m4)
	-(cd $(top_srcdir)/m4 && rm -f lt~obsolete.m4)
	-find $(top_srcdir)/ -name "Makefile" -exec rm {} \;
	-find $(top_srcdir)/ -name "Makefile.in" -exec rm {} \;
	-find $(top_srcdir)/ -name ".dirstamp" -exec rm {} \;
	-find $(top_srcdir) -depth -name ".deps" -exec rm -rf {} \;