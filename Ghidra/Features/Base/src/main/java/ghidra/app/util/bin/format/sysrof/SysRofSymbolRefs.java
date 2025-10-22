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

public class SysRofSymbolRefs  implements StructConverter
{
	public static final int ER_ENTRY = 0;
	public static final int ER_DATA = 1;
	public static final int ER_NOTDEF = 2;
	public static final int ER_NOTSPEC = 3;

	private List<Integer> types = new ArrayList<>();
	private List<String> names = new ArrayList<>();
	private boolean nameExpected = false;
	
	public void parse(BinaryReader reader) throws IOException, SysRofException {
		if ((reader.readNextByte() & 0x7f) != 0xc)
			throw new SysRofException("Internal error: invalid symbol ref header");
		byte len = reader.readNextByte();
		long end = reader.getPointerIndex() + (len & 0xff) - 2;
		while (reader.getPointerIndex() + 1 < end)
		{
			if (!nameExpected)
			{
				types.add((reader.readNextByte() >> 6) & 3);
				nameExpected = true;
				if (reader.getPointerIndex() + 1 >= end)
					break;
			}
			names.add(reader.readNextAsciiString(reader.readNextByte()));
			nameExpected = false;
		}
		reader.setPointerIndex(end);
	}

	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return StructConverterUtil.toDataType(SysRofUnitHeader.class);
	}

	public List<Integer> getTypes() {
		return types;
	}

	public List<String> getNames() {
		return names;
	}

}
