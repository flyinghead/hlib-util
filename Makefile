all: hlib-nm hlib-ar

FLAGS := -O2 -std=c++11

hlib-nm: hlib-nm.cpp
	c++ -o $@ $^ $(FLAGS)

hlib-ar: hlib-ar.cpp
	c++ -o $@ $^ $(FLAGS)

clean:
	rm -f *.o hlib-nm hlib-ar

