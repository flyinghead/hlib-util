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

public class SysRofSymbol
{
	public static final int ED_TYPE_ENTRY = 0;
	public static final int ED_TYPE_DATA = 1;
	public static final int ED_TYPE_CONST = 2;
	public static final int ED_TYPE_NOTSPEC = 7;

	private short section;
	private int type;
	private String name;
	private int value;

	public SysRofSymbol() {
	}

	public SysRofSymbol(short section, int type, String name, int value) {
		this.section = section;
		this.type = type;
		this.name = name;
		this.value = value;
	}

	public void relocate(int offset) {
		if (isAddress())
			value += offset;
	}
	
	public short getSection() {
		return section;
	}

	public int getType() {
		return type;
	}

	public String getName() {
		return name;
	}

	public void setName(String name) {
		this.name = name;
	}

	public int getValue() {
		return value;
	}

	public boolean isConstant() {
		return type == ED_TYPE_CONST;
	}

	public boolean isAddress() {
		return type == ED_TYPE_ENTRY
				|| type == ED_TYPE_DATA;
	}

	public boolean isFunction() {
		return type == ED_TYPE_ENTRY;
	}
}
