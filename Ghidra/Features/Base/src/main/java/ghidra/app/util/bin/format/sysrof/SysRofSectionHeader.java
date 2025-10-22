/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.sysrof;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.StructConverter;
import ghidra.app.util.bin.StructConverterUtil;
import ghidra.program.model.data.DataType;
import ghidra.util.exception.DuplicateNameException;

public class SysRofSectionHeader implements StructConverter
{
	// Section content
	public static final int CONTENTS_CODE = 0;
	public static final int CONTENTS_DATA = 1;
	public static final int CONTENTS_STACK = 2;
	public static final int CONTENTS_DUMMY = 3;
	public static final int CONTENTS_SPECIAL = 4;
	public static final int CONTENTS_NONSPEC = 0xf;

	// Section concat
	public static final int CONCAT_SIMPLE = 0;
	public static final int CONCAT_SHAREDC = 1;
	public static final int CONCAT_DUMMY = 2;
	public static final int CONCAT_GROUP = 3;
	public static final int CONCAT_SHARED = 4;
	public static final int CONCAT_PRIVATE = 5;
	public static final int CONCAT_UNSPEC = 0xf;

	private int format;
	private int address;
	private int length;
	private int align;
	private int contents;
	private int concat;
	private byte rwxInit;
	private int bitfieldMode;
	private String name;
	private int index;
	private int relocationOffset;
	
	private List<SysRofObjectData> objects = new ArrayList<>();
	private List<SysRofRelocation> relocs = new ArrayList<>();

	public SysRofSectionHeader(BinaryReader reader, int index) throws IOException, SysRofException {
		if ((reader.readNextByte() & 0x7f) != 8)
			throw new SysRofException("Internal error: invalid section header");
		byte len = reader.readNextByte();
		long end = reader.getPointerIndex() + (len & 0xff) - 2;
		format = reader.readNextByte() & 3;
		address = reader.readNextInt();
		length = reader.readNextInt();
		align = reader.readNextInt();
		int i = reader.readNextByte();
		contents = (i >> 4) & 0xf;
		concat = i & 0xf;
		rwxInit = reader.readNextByte();
		bitfieldMode = (reader.readNextByte() >> 6) & 3;
		name = reader.readNextAsciiString(reader.readNextByte());
		reader.setPointerIndex(end);
		this.index = index;
	}
	
	public void relocate(int offset) {
		relocationOffset = offset;
		address += offset;
		for (SysRofObjectData o : objects)
			if (o.getAddress() != -1)
				o.setAddress(o.getAddress() + offset);
	}
	
	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return StructConverterUtil.toDataType(SysRofSectionHeader.class);
	}

	public int getAddress() {
		return address;
	}

	public int getLength() {
		return length;
	}

	public String getName() {
		return name;
	}

	public boolean isCode() {
		return contents == CONTENTS_CODE;
	}

	public boolean isData() {
		return contents == CONTENTS_DATA;
	}
	
	public boolean isReadable() {
		return ((rwxInit >> 6) & 3) != 0;
	}
	public boolean isWritable() {
		return ((rwxInit >> 4) & 3) != 0;
	}
	public boolean isExecutable() {
		return ((rwxInit >> 2) & 3) != 0;
	}
	public boolean isInitialized() {
		return ((rwxInit >> 0) & 3) != 0;
	}

	public List<SysRofObjectData> getObjects() {
		return objects;
	}
	
	public void addObject(SysRofObjectData o) {
		objects.add(o);
	}

	public List<SysRofRelocation> getRelocs() {
		return relocs;
	}

	public void addReloc(SysRofRelocation reloc) {
		relocs.add(reloc);
	}

	public int getIndex() {
		return index;
	}

	@Override
	public String toString() {
		return "SysRofSectionHeader [format=" + format + ", address=" + address + ", length=" + length + ", align="
				+ align + ", contents=" + contents + ", concat=" + concat + ", rwxInit=" + rwxInit + ", bitfieldMode="
				+ bitfieldMode + ", name=" + name + "]";
	}

	public int getRelocationOffset() {
		return relocationOffset;
	}
}
