//
// Simple nm utility for Hitachi SH4 compîler libraries
//
// args: nm -so -f posix $lib
// output: modem.elf.lib[vxd_int.obj.elf]: __TIES_validation__FUc U
// use: awk 'print $2'
#include <stdio.h>
#include <cstring>
#include <stdlib.h>
#include <unistd.h>
#include <ctype.h>

int main(int argc, char *argv[])
{
	char c;
	while ((c = getopt (argc, argv, "sof:")) != -1)
		switch (c)
		{
		case 's':
		case 'o':
			break;
		case 'f':
			if (optarg[0] != 'p' && optarg[0] != 'P') {
				fprintf(stderr, "Only -f posix is supported\n");
				return 1;
			}
			break;
		case '?':
			if (optopt == 'f')
				fprintf (stderr, "Option -%c requires an argument.\n", optopt);
			else if (isprint (optopt))
				fprintf (stderr, "Unknown option `-%c'.\n", optopt);
			else
				fprintf (stderr, "Unknown option character `\\x%x'.\n", optopt);
			return 1;
		default:
			abort();
		}

	if (optind >= argc)
	{
		printf("Usage: %s <LIBFILE>\n", argv[0]);
		return 1;
	}
	FILE *lib = fopen(argv[optind], "rb");
	if (lib == nullptr)
	{
		perror(argv[optind]);
		return 1;
	}
	while (true)
	{
		long pos = ftell(lib);
		int b = fgetc(lib);
		if (b == EOF)
			break;
		if (b == 0)
			continue;
		int len = fgetc(lib);
		if (len == EOF || len == 0)
		{
			fprintf(stderr, "Invalid Hitachi library file\n");
			return 1;
		}
		if (b == 0x64)
		{
			int l = len;
			while (l > 3)
			{
				fseek(lib, 2, SEEK_CUR);
				int nameLen = fgetc(lib);
				if (nameLen == EOF)
				{
					fprintf(stderr, "Truncated file\n");
					exit(1);
				}
				l -= 3;
				if (nameLen == 0)
					continue;

				char name[256];
				if (fread(name, 1, nameLen, lib) != nameLen)
				{
					fprintf(stderr, "Truncated file\n");
					exit(1);
				}
				name[nameLen] = '\0';
				if (name[0] != '\0')
					printf("%s[?]: %s ?\n", argv[optind], name);
				l -= nameLen;
			}
		}
		fseek(lib, pos + len, SEEK_SET);
	}
	fclose(lib);

	return 0;
}
