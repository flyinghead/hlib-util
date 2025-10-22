//
// Extract object files from Hitachi SH4 compiler libraries
//
#include <stdio.h>
#include <cstring>

int main(int argc, char *argv[])
{
	if (argc >= 2 && argv[1][0] != 'x') {
		fprintf(stderr, "Only x option is supported\n");
		return 1;
	}
	if (argc < 3)
	{
		printf("Usage: %s x <LIBFILE>\n", argv[0]);
		return 1;
	}
	FILE *lib = fopen(argv[2], "rb");
	if (lib == nullptr)
	{
		perror(argv[2]);
		return 1;
	}
	int magic;
	while (true)
	{
		long pos = ftell(lib);
		if (fread(&magic, sizeof(magic), 1, lib) != 1)
			break;
		if (magic != 0x80002180)
		{
			fseek(lib, 256 - sizeof(magic), SEEK_CUR);
			continue;
		}
		//printf("Magic found at offset %ld\n", pos);
		fseek(lib, 32 - sizeof(magic) + 31, SEEK_CUR);
		int len = fgetc(lib);
		char name[256];
		fread(name, len, 1, lib);
		name[len] = '\0';
		strcat(name, ".obj");
		fseek(lib, pos, SEEK_SET);
		printf("Extracting %s\n", name);
		FILE *o = fopen(name, "wb");
		if (o == nullptr)
		{
			perror(name);
			fseek(lib, 256, SEEK_CUR);
			continue;
		}
		char buf[256];
		bool first = true;
		while (true)
		{
			long l = fread(buf, 1, sizeof(buf), lib);
			if (first)
				first = false;
			else if (l > 32)
			{
				if (*(int *)buf == 0x80002180)
				{
					fseek(lib, -l, SEEK_CUR);
					break;
				}
			}
			fwrite(buf, 1, l, o);
			if (l < sizeof(buf))
				break;
		}
		fclose(o);
	}
	fclose(lib);

	return 0;
}
