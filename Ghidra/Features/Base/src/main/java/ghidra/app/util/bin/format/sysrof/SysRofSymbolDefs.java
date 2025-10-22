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

public class SysRofSymbolDefs  implements StructConverter
{
	private List<SysRofSymbol> symbols = new ArrayList<>();
	private boolean nameExpected = false;

	public void parse(BinaryReader reader) throws IOException, SysRofException {
		if ((reader.readNextByte() & 0x7f) != 0x14)
			throw new SysRofException("Internal error: invalid symbol def header");
		byte len = reader.readNextByte();
		long end = reader.getPointerIndex() + (len & 0xff) - 2;
		while (reader.getPointerIndex() + 1 < end)
		{
			if (!nameExpected) {
				short section = reader.readNextShort();
				int type = (reader.readNextByte() >> 5) & 7;
				int value = 0;
				// FIXME a symbol def can be split over two chunks. See kamuitl_kamui_lib_.obj _kmtlPrecomputePointLightIndirect
				if (type == SysRofSymbol.ED_TYPE_ENTRY
						|| type == SysRofSymbol.ED_TYPE_DATA
						|| type == SysRofSymbol.ED_TYPE_CONST)
					value = reader.readNextInt();
				symbols.add(new SysRofSymbol(section, 
						type, 
						null,
						value));
				nameExpected = true;
				if (reader.getPointerIndex() + 1 >= end)
					break;
			}
			symbols.get(symbols.size() - 1).setName(reader.readNextAsciiString(reader.readNextByte()));
			nameExpected = false;
		}
		reader.setPointerIndex(end);
	}

	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return StructConverterUtil.toDataType(SysRofUnitHeader.class);
	}

	public List<SysRofSymbol> getSymbols() {
		return symbols;
	}
}
