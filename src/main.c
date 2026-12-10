#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include "util.h"
#include "log.h"
#include "config.h"
#include "chipvpn.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <sys/un.h>
#include <poll.h> 
#include <errno.h>
#include <fcntl.h>

volatile sig_atomic_t quit = 0;

void terminate(int type) {
	(void)type;

	quit = 1;
}

int chipvpn_main() {
	srand((unsigned int)time(NULL));

	signal(SIGINT, terminate);
	signal(SIGTERM, terminate);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, terminate);
	signal(SIGQUIT, terminate);

	setbuf(stdout, 0);

	chipvpn_log_tty_lock();

	chipvpn_t vpn = {0};

	if(!chipvpn_init(&vpn)) {
		chipvpn_log_tty_unlock();
		LOG_ERR("unable to initialise chipvpn\n");
		return 1;
	}

	while(!quit) {
		chipvpn_poll(&vpn, 200);
		if(!quit) {
			chipvpn_service(&vpn);
		}
	}

	chipvpn_log_tty_unlock();
	LOG_INFO("interrupt received\n");

	chipvpn_cleanup(&vpn);

	LOG_INFO("exiting...\n");

	return 0;
}

int main(int argc, char const *argv[]) {
	printf("\n");
	printf(" ██████╗██╗  ██╗██╗██████╗ ██╗   ██╗██████╗ ███╗   ██╗\n");
	printf("██╔════╝██║  ██║██║██╔══██╗██║   ██║██╔══██╗████╗  ██║\n");
	printf("██║     ███████║██║██████╔╝██║   ██║██████╔╝██╔██╗ ██║\n");
	printf("██║     ██╔══██║██║██╔═══╝ ╚██╗ ██╔╝██╔═══╝ ██║╚██╗██║\n");
	printf("╚██████╗██║  ██║██║██║      ╚████╔╝ ██║     ██║ ╚████║\n");
	printf(" ╚═════╝╚═╝  ╚═╝╚═╝╚═╝       ╚═══╝  ╚═╝     ╚═╝  ╚═══╝\n");
	printf("\n");

	LOG_INFO("chipvpn v%llu\n", CHIPVPN_VERSION);
	LOG_INFO("compiled on %s %s\n", __DATE__, __TIME__);

	if(!(argc > 1 && argv[1] != NULL)) {
		LOG_ERR("config path required\n");
		exit(1);
	}

	return chipvpn_main();
}