#include <stdio.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
	char byte = 0;
	int status;
	pid_t child = fork();

	if (child < 0) {
		perror("fork");
		return 1;
	}

	if (child == 0) {
		/* Report readiness, then wait for the test to load its policy. */
		if (write(STDOUT_FILENO, &byte, 1) != 1)
			return 1;

		ssize_t n = read(STDIN_FILENO, &byte, 1);
		if (n < 0)
			return 1;
		if (n == 0)
			return 0;

		prctl(0xdead, 0, 0, 0, 0);

		/* Report completion and stay alive for the map checks. */
		if (write(STDOUT_FILENO, &byte, 1) != 1)
			return 1;

		return read(STDIN_FILENO, &byte, 1) != 0;
	}

	/* Stay alive as the child's ancestor and reap it after cleanup. */
	if (waitpid(child, &status, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
